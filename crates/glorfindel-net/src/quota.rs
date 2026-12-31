//! The replicated log of calls made to an outside service.
//!
//! 2026-12-31, Claude (for alvonellos). Why: the free VirusTotal key allows
//! 4 calls a minute and 500 a day; a new leader must not forget what the old one
//! spent. Idea: entries travel as an *age*, not a timestamp, and each computer
//! converts that into its own clock. Wrong clocks on other machines therefore
//! cannot inflate the budget.

use crate::{config::QuotaLimits, identity::NodeId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MINUTE: u64 = 60_000;
const DAY: u64 = 86_400_000;
/// Added to each window. A call may start up to this long after its reservation
/// (see [`GRANT_TTL_MS`]), so the windows must be this much wider.
const MARGIN: u64 = GRANT_TTL_MS;
/// A reservation not confirmed by a quorum within this time is never granted.
pub const GRANT_TTL_MS: u64 = 2_000;
/// Entries older than this are forgotten.
const KEEP: u64 = DAY + 3_600_000;

/// Most entries remembered; above the largest daily limit.
pub const MAX_ENTRIES: usize = 1_100;

/// Unique, random identifier of one reservation.
pub type EntryId = [u8; 16];

/// An entry as sent over the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireEntry {
    /// Reservation ID.
    pub id: EntryId,
    /// Milliseconds since the reservation, according to the sender.
    pub age_ms: u64,
    /// Leader that made it.
    pub by: NodeId,
}

/// An entry as stored: `at_ms` is on *this* computer's wall clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// When, locally.
    pub at_ms: u64,
    /// Leader that made it.
    pub by: NodeId,
}

/// Returned when the budget is spent.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("quota exhausted; retry in {retry_after_ms} ms")]
pub struct Exhausted {
    /// Shortest wait after which a call would be allowed.
    pub retry_after_ms: u64,
}

/// A grow-only set of reservations; merging is order-independent.
///
/// ```
/// use glorfindel_net::{config::QuotaLimits, identity::NodeId, quota::QuotaLog};
/// let limits = QuotaLimits { per_minute: 1, per_day: 10, min_spacing_ms: 0 };
/// let mut log = QuotaLog::default();
/// log.reserve([1; 16], NodeId([9; 32]), 1_000, &limits).unwrap();
/// let denied = log.reserve([2; 16], NodeId([9; 32]), 1_000, &limits).unwrap_err();
/// assert_eq!(denied.retry_after_ms, 62_000);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaLog(BTreeMap<EntryId, Entry>);

impl QuotaLog {
    /// Number of remembered entries.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether this reservation is known.
    pub fn contains(&self, id: &EntryId) -> bool {
        self.0.contains_key(id)
    }

    /// Milliseconds to wait before another call fits every limit (0 = now).
    pub fn wait_ms(&self, now_ms: u64, limits: &QuotaLimits) -> u64 {
        let mut times: Vec<u64> = self.0.values().map(|e| e.at_ms).collect();
        times.sort_unstable_by(|a, b| b.cmp(a)); // newest first
        // The call that must leave a window before one more fits is the
        // `limit`-th newest.
        let window = |limit: u32, span: u64| {
            (limit as usize)
                .checked_sub(1)
                .and_then(|i| times.get(i))
                .map_or(0, |t| (t + span).saturating_sub(now_ms))
        };
        // The margin counts here too: the previous call may have started late,
        // and this one can start at once.
        let spacing = times
            .first()
            .filter(|_| limits.min_spacing_ms > 0)
            .map_or(0, |t| {
                (t + limits.min_spacing_ms + MARGIN).saturating_sub(now_ms)
            });
        window(limits.per_minute, MINUTE + MARGIN)
            .max(window(limits.per_day, DAY + MARGIN))
            .max(spacing)
    }

    /// Adds a reservation if every limit allows it.
    pub fn reserve(
        &mut self,
        id: EntryId,
        by: NodeId,
        now_ms: u64,
        limits: &QuotaLimits,
    ) -> Result<(), Exhausted> {
        match self.wait_ms(now_ms, limits) {
            0 => {
                self.0.insert(id, Entry { at_ms: now_ms, by });
                Ok(())
            }
            retry_after_ms => Err(Exhausted { retry_after_ms }),
        }
    }

    /// Learns entries from another computer. When both sides know an entry the
    /// later local time wins, which is the cautious choice.
    pub fn merge(&mut self, entries: &[WireEntry], now_ms: u64) {
        for w in entries.iter().filter(|w| w.age_ms < KEEP) {
            let at_ms = now_ms.saturating_sub(w.age_ms);
            let e = self.0.entry(w.id).or_insert(Entry { at_ms, by: w.by });
            e.at_ms = e.at_ms.max(at_ms);
        }
        self.0.retain(|_, e| now_ms.saturating_sub(e.at_ms) < KEEP);
        // Bounded so a vote still fits one packet. What remains exceeds any
        // daily limit, so dropping the oldest cannot free budget.
        while self.0.len() > MAX_ENTRIES {
            let Some(oldest) = self
                .0
                .iter()
                .min_by_key(|(_, e)| e.at_ms)
                .map(|(id, _)| *id)
            else {
                break;
            };
            self.0.remove(&oldest);
        }
    }

    /// Moves every entry later, after the wall clock jumped forward.
    pub fn shift(&mut self, by_ms: u64) {
        for e in self.0.values_mut() {
            e.at_ms = e.at_ms.saturating_add(by_ms);
        }
    }

    /// Converts entries for sending, newest first.
    pub fn to_wire(&self, now_ms: u64) -> Vec<WireEntry> {
        let mut out: Vec<WireEntry> = self
            .0
            .iter()
            .map(|(id, e)| WireEntry {
                id: *id,
                age_ms: now_ms.saturating_sub(e.at_ms),
                by: e.by,
            })
            .filter(|w| w.age_ms < KEEP)
            .collect();
        out.sort_by_key(|w| (w.age_ms, w.id));
        out
    }
}
