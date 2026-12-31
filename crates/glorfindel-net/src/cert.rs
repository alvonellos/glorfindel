//! Short-lived certificates for the keys that sign packets.
//!
//! 2026-12-31, Claude (for alvonellos). Why: alvonellos asked for randomly generated,
//! short-lived certificates. Idea: the long-term key of a computer (the one in
//! the member list) signs a fresh random *session* key that expires within a
//! day. Packets are signed with the session key, so the long-term key is used
//! rarely and a stolen session key soon stops working. These are compact
//! glorfindel certificates, not X.509.

use crate::identity::{Identity, NodeId, verify};
use serde::{Deserialize, Serialize};

/// How long a certificate is valid.
pub const LIFETIME_MS: u64 = 24 * 3_600_000;
/// Tolerated difference between two computers' wall clocks.
pub const SKEW_MS: u64 = 2 * 3_600_000;

/// "This session key speaks for this computer between these times."
///
/// ```
/// use glorfindel_net::{cert::{Certificate, LIFETIME_MS, SKEW_MS}, identity::Identity};
/// let long_term = Identity::from_seed([1; 32]);
/// let session = Identity::from_seed([2; 32]);
/// let cert = Certificate::issue(&long_term, session.id(), 1_000_000_000);
/// assert!(cert.valid_at(1_000_000_000));
/// assert!(!cert.valid_at(1_000_000_000 + LIFETIME_MS + SKEW_MS + 1));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    /// The long-term identity.
    pub subject: NodeId,
    /// Public half of the session key.
    pub session: NodeId,
    /// Issue time, milliseconds since 1970.
    pub not_before_ms: u64,
    /// Expiry time.
    pub not_after_ms: u64,
    signature: Vec<u8>,
}

fn statement(subject: NodeId, session: NodeId, from: u64, to: u64) -> Vec<u8> {
    [
        &b"glorfindel-net v1 certificate"[..],
        &subject.0,
        &session.0,
        &from.to_le_bytes(),
        &to.to_le_bytes(),
    ]
    .concat()
}

impl Certificate {
    /// Signs `session` for [`LIFETIME_MS`] starting now.
    pub fn issue(long_term: &Identity, session: NodeId, now_ms: u64) -> Self {
        let subject = long_term.id();
        let not_after_ms = now_ms.saturating_add(LIFETIME_MS);
        let signature = long_term
            .sign(&statement(subject, session, now_ms, not_after_ms))
            .to_vec();
        Certificate {
            subject,
            session,
            not_before_ms: now_ms,
            not_after_ms,
            signature,
        }
    }

    /// Whether the subject really signed it, for no longer than allowed.
    pub fn authentic(&self) -> bool {
        let text = statement(
            self.subject,
            self.session,
            self.not_before_ms,
            self.not_after_ms,
        );
        self.not_after_ms.saturating_sub(self.not_before_ms) <= LIFETIME_MS
            && <&[u8; 64]>::try_from(self.signature.as_slice())
                .is_ok_and(|s| verify(self.subject, &text, s))
    }

    /// Whether the time window covers `now_ms`, allowing for [`SKEW_MS`].
    pub fn valid_at(&self, now_ms: u64) -> bool {
        now_ms.saturating_add(SKEW_MS) >= self.not_before_ms
            && now_ms <= self.not_after_ms.saturating_add(SKEW_MS)
    }

    /// True once half the lifetime has passed, or the clock went back.
    pub fn due_for_renewal(&self, now_ms: u64) -> bool {
        now_ms < self.not_before_ms || now_ms - self.not_before_ms >= LIFETIME_MS / 2
    }
}
