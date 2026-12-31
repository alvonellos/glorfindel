//! Per-source request quotas that survive restarts.
//!
//! 2026-12-31 (Claude): the free VirusTotal key allows 4 requests a minute and
//! 500 a day. If the counters lived only in memory, restarting the scanner would
//! forget them and burn the key, so they are saved to a small JSON file.

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const DAY: u64 = 86_400;
const MINUTE: u64 = 60;

/// Source of the current time, so tests don't have to sleep.
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch.
    fn now(&self) -> u64;
}

/// The real clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// Requests allowed per sliding minute and per UTC day. Zero disables a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    /// Sliding 60 second window.
    pub per_minute: u32,
    /// Calendar day in UTC.
    pub per_day: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    day: u64,
    used_today: u32,
    recent: VecDeque<u64>,
    blocked_until: u64,
}

/// A thread-safe limiter for one source.
///
/// ```
/// use glorfindel_lookup::{Limit, RateLimiter};
/// let limiter = RateLimiter::in_memory(Limit { per_minute: 1, per_day: 10 });
/// assert!(limiter.try_acquire().is_ok());
/// let wait = limiter.try_acquire().unwrap_err();
/// assert!(wait.as_secs() <= 60);
/// ```
pub struct RateLimiter {
    limit: Limit,
    clock: Arc<dyn Clock>,
    path: Option<PathBuf>,
    state: Mutex<State>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// A limiter that forgets on exit. For tests and keyless local use.
    pub fn in_memory(limit: Limit) -> Self {
        Self::with_clock(limit, Arc::new(SystemClock))
    }

    /// An in-memory limiter with a caller-supplied clock.
    pub fn with_clock(limit: Limit, clock: Arc<dyn Clock>) -> Self {
        RateLimiter {
            limit,
            clock,
            path: None,
            state: Mutex::default(),
        }
    }

    /// Load counters from `path` and save them after every change.
    ///
    /// A missing file starts fresh. An unreadable or corrupt file is an error:
    /// guessing "nothing used yet" could exceed the quota.
    pub fn persistent(limit: Limit, clock: Arc<dyn Clock>, path: PathBuf) -> io::Result<Self> {
        let state = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e),
        };
        Ok(RateLimiter {
            limit,
            clock,
            path: Some(path),
            state: Mutex::new(state),
        })
    }

    /// Reserve one request, or say how long to wait. Never sleeps.
    pub fn try_acquire(&self) -> Result<(), Duration> {
        let now = self.clock.now();
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        // Only move forward: a clock set backwards must not refill the quota.
        if now / DAY > s.day {
            s.day = now / DAY;
            s.used_today = 0;
        }
        while s.recent.front().is_some_and(|&t| t + MINUTE <= now) {
            s.recent.pop_front();
        }
        if now < s.blocked_until {
            return Err(Duration::from_secs(s.blocked_until - now));
        }
        if s.used_today >= self.limit.per_day || self.limit.per_minute == 0 {
            return Err(Duration::from_secs(
                (s.day + 1) * DAY - now.min((s.day + 1) * DAY),
            ));
        }
        if s.recent.len() >= self.limit.per_minute as usize {
            let oldest = s.recent.front().copied().unwrap_or(now);
            return Err(Duration::from_secs((oldest + MINUTE).saturating_sub(now)));
        }
        s.used_today += 1;
        s.recent.push_back(now);
        // If the count can't be saved, refuse: an uncounted request is worse.
        self.save(&s).map_err(|_| Duration::from_secs(MINUTE))
    }

    /// The server said we are over quota: stay quiet for `wait`.
    pub fn block_for(&self, wait: Duration) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.blocked_until = self.clock.now().saturating_add(wait.as_secs());
        let _ = self.save(&s);
    }

    /// Raise today's count to at least `used`, from a record that outlives the
    /// quota file (the ledger) or from the server itself. It never lowers it,
    /// so deleting or editing the file can't buy extra requests.
    pub fn absorb(&self, used: u32) {
        let now = self.clock.now();
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if now / DAY > s.day {
            s.day = now / DAY;
            s.used_today = 0;
        }
        s.used_today = s.used_today.max(used);
        let _ = self.save(&s);
    }

    fn save(&self, state: &State) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        // Write then rename, so a crash can't leave half a file behind.
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec(state).map_err(io::Error::other)?)?;
        fs::rename(tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Fake(AtomicU64);
    impl Clock for Fake {
        fn now(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn clock(at: u64) -> Arc<Fake> {
        Arc::new(Fake(AtomicU64::new(at)))
    }

    const FREE: Limit = Limit {
        per_minute: 4,
        per_day: 500,
    };

    #[test]
    fn minute_window_slides() {
        let c = clock(DAY * 10);
        let l = RateLimiter::with_clock(FREE, c.clone());
        for _ in 0..4 {
            l.try_acquire().unwrap();
        }
        assert_eq!(l.try_acquire(), Err(Duration::from_secs(60)));
        c.0.fetch_add(59, Ordering::SeqCst);
        assert_eq!(l.try_acquire(), Err(Duration::from_secs(1)));
        c.0.fetch_add(1, Ordering::SeqCst);
        assert!(l.try_acquire().is_ok());
    }

    #[test]
    fn day_quota_resets_at_utc_midnight() {
        let c = clock(DAY * 10);
        let l = RateLimiter::with_clock(
            Limit {
                per_minute: 100,
                per_day: 2,
            },
            c.clone(),
        );
        l.try_acquire().unwrap();
        l.try_acquire().unwrap();
        assert_eq!(l.try_acquire(), Err(Duration::from_secs(DAY)));
        c.0.store(DAY * 11, Ordering::SeqCst);
        assert!(l.try_acquire().is_ok());
    }

    #[test]
    fn clock_going_backwards_does_not_refill() {
        let c = clock(DAY * 10);
        let l = RateLimiter::with_clock(
            Limit {
                per_minute: 100,
                per_day: 1,
            },
            c.clone(),
        );
        l.try_acquire().unwrap();
        c.0.store(DAY * 9, Ordering::SeqCst);
        assert!(l.try_acquire().is_err());
    }

    #[test]
    fn zero_disables() {
        for limit in [
            Limit {
                per_minute: 0,
                per_day: 5,
            },
            Limit {
                per_minute: 5,
                per_day: 0,
            },
        ] {
            assert!(RateLimiter::in_memory(limit).try_acquire().is_err());
        }
    }

    #[test]
    fn server_backoff_is_honoured() {
        let c = clock(1000);
        let l = RateLimiter::with_clock(FREE, c.clone());
        l.block_for(Duration::from_secs(30));
        assert_eq!(l.try_acquire(), Err(Duration::from_secs(30)));
        c.0.store(1030, Ordering::SeqCst);
        assert!(l.try_acquire().is_ok());
    }

    #[test]
    fn absorbed_counts_only_ever_raise() {
        let c = clock(DAY * 3);
        let l = RateLimiter::with_clock(
            Limit {
                per_minute: 9,
                per_day: 3,
            },
            c.clone(),
        );
        l.try_acquire().unwrap();
        l.absorb(0);
        l.try_acquire().unwrap();
        l.absorb(3);
        assert!(l.try_acquire().is_err());
        c.0.store(DAY * 4, Ordering::SeqCst);
        assert!(l.try_acquire().is_ok());
    }

    #[test]
    fn counters_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vt.json");
        let limit = Limit {
            per_minute: 100,
            per_day: 1,
        };
        let first = RateLimiter::persistent(limit, clock(DAY), path.clone()).unwrap();
        first.try_acquire().unwrap();
        let second = RateLimiter::persistent(limit, clock(DAY), path).unwrap();
        assert!(second.try_acquire().is_err());
    }

    #[test]
    fn corrupt_state_is_an_error_not_a_fresh_quota() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vt.json");
        fs::write(&path, b"{half").unwrap();
        assert!(RateLimiter::persistent(FREE, clock(0), path).is_err());
    }

    #[test]
    fn unsaveable_state_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-dir").join("vt.json");
        let l = RateLimiter::persistent(FREE, clock(0), path).unwrap();
        assert!(l.try_acquire().is_err());
    }

    #[test]
    fn concurrent_callers_never_exceed_quota() {
        let l = Arc::new(RateLimiter::with_clock(FREE, clock(DAY)));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let l = l.clone();
                std::thread::spawn(move || l.try_acquire().is_ok())
            })
            .collect();
        let granted = handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .filter(|&ok| ok)
            .count();
        assert_eq!(granted, 4);
    }
}
