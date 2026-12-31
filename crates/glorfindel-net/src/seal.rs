//! Turns a message into a packet nobody else can read, forge or replay.
//!
//! 2026-12-31, Claude (for alvonellos). Why: anyone on the LAN can send UDP.
//! Idea: sign with the sender's Ed25519 key, then encrypt with
//! XChaCha20-Poly1305 under the cluster key. The signature covers the addressee
//! (so a vote for one candidate cannot be replayed to another), the roster, and
//! a (boot, sequence) pair checked against a replay window.
//!
//! Everything is behind [`Sealer`], so another cipher can be swapped in without
//! touching the election.

use crate::{
    cert::Certificate,
    identity::{Identity, NodeId, verify},
    message::{Envelope, Message},
    roster::Roster,
};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAGIC: &[u8; 4] = b"GLF1";
const DOMAIN: &[u8] = b"glorfindel-net v1 packet";
/// Largest UDP payload over IPv4.
pub const MAX_PACKET: usize = 65_507;

/// Why a packet was refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// Not ours, damaged, or encrypted with another cluster key.
    #[error("unreadable packet")]
    Unreadable,
    /// Sender is not in the roster or the signature is wrong.
    #[error("bad sender or signature")]
    Forged,
    /// The sender has a different member list.
    #[error("roster mismatch")]
    RosterMismatch,
    /// Addressed to someone else.
    #[error("not for us")]
    NotForUs,
    /// Already seen, or older than the replay window.
    #[error("replayed packet")]
    Replay,
    /// The sender's certificate is out of date or from the future.
    #[error("certificate expired or not yet valid")]
    Expired,
    /// Would not fit in one datagram.
    #[error("message too large")]
    TooLarge,
    /// The operating system gave no randomness.
    #[error("no randomness")]
    NoRandom,
}

/// A replaceable packet protection scheme.
pub trait Sealer {
    /// Protects one outgoing message.
    fn seal(&mut self, envelope: &Envelope) -> Result<Vec<u8>, SealError>;
    /// Verifies one incoming packet and returns its sender.
    fn open(&mut self, packet: &[u8]) -> Result<(NodeId, Envelope), SealError>;
}

#[derive(Serialize, Deserialize)]
struct Body {
    certificate: Certificate,
    to: NodeId,
    boot: u64,
    seq: u64,
    roster: [u8; 32],
    message: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    body: Vec<u8>,
    sig: Vec<u8>,
}

/// Highest sequence seen from a sender, plus a bitmap of the 64 before it, so
/// that reordered packets are accepted once.
#[derive(Clone, Copy, Default)]
struct Window {
    boot: u64,
    top: u64,
    seen: u64,
}

impl Window {
    fn accept(&mut self, boot: u64, seq: u64) -> bool {
        if boot < self.boot {
            return false;
        }
        if boot > self.boot {
            *self = Window {
                boot,
                top: 0,
                seen: 0,
            };
        }
        if seq > self.top {
            let shift = seq - self.top;
            self.seen = if shift >= 64 { 0 } else { self.seen << shift };
            self.seen |= 1;
            self.top = seq;
            return true;
        }
        let back = self.top - seq;
        if back >= 64 || self.seen & (1 << back) != 0 {
            return false;
        }
        self.seen |= 1 << back;
        true
    }
}

/// The default [`Sealer`].
pub struct SignedCipher {
    identity: Identity,
    /// The short-lived key that signs packets, and its certificate.
    session: Option<(Identity, Certificate)>,
    clock: fn() -> u64,
    cipher: XChaCha20Poly1305,
    roster: Roster,
    boot: u64,
    seq: u64,
    windows: BTreeMap<NodeId, Window>,
}

impl SignedCipher {
    /// `boot` must be larger than on any earlier run; use [`crate::store::Durable::boot`].
    pub fn new(identity: Identity, cluster_key: [u8; 32], roster: Roster, boot: u64) -> Self {
        SignedCipher {
            identity,
            session: None,
            clock: system_ms,
            cipher: XChaCha20Poly1305::new(&cluster_key.into()),
            roster,
            boot,
            seq: 0,
            windows: BTreeMap::new(),
        }
    }

    /// Replaces the wall clock, for tests.
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    /// The current session key, renewed when half its life has passed.
    fn session(&mut self) -> Result<(Identity, Certificate), SealError> {
        let now = (self.clock)();
        let fresh = self.session.take().filter(|(_, c)| !c.due_for_renewal(now));
        let pair = match fresh {
            Some(pair) => pair,
            None => {
                let seed = Identity::random_seed().map_err(|_| SealError::NoRandom)?;
                let key = Identity::from_seed(seed);
                let certificate = Certificate::issue(&self.identity, key.id(), now);
                (key, certificate)
            }
        };
        self.session = Some(pair.clone());
        Ok(pair)
    }
}

fn system_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn signed_bytes(body: &[u8]) -> Vec<u8> {
    [DOMAIN, body].concat()
}

impl Sealer for SignedCipher {
    fn seal(&mut self, envelope: &Envelope) -> Result<Vec<u8>, SealError> {
        self.seq += 1;
        let (session, certificate) = self.session()?;
        let body = postcard::to_stdvec(&Body {
            certificate,
            to: envelope.to,
            boot: self.boot,
            seq: self.seq,
            roster: self.roster.digest(),
            message: postcard::to_stdvec(&envelope.message).map_err(|_| SealError::TooLarge)?,
        })
        .map_err(|_| SealError::TooLarge)?;
        let sig = session.sign(&signed_bytes(&body)).to_vec();
        let plain = postcard::to_stdvec(&Signed { body, sig }).map_err(|_| SealError::TooLarge)?;
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).map_err(|_| SealError::NoRandom)?;
        let sealed = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: MAGIC,
                },
            )
            .map_err(|_| SealError::TooLarge)?;
        let packet = [&MAGIC[..], &nonce, &sealed].concat();
        if packet.len() > MAX_PACKET {
            return Err(SealError::TooLarge);
        }
        Ok(packet)
    }

    fn open(&mut self, packet: &[u8]) -> Result<(NodeId, Envelope), SealError> {
        let rest = packet.strip_prefix(MAGIC).ok_or(SealError::Unreadable)?;
        if rest.len() < 24 {
            return Err(SealError::Unreadable);
        }
        let (nonce, sealed) = rest.split_at(24);
        let plain = self
            .cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: MAGIC,
                },
            )
            .map_err(|_| SealError::Unreadable)?;
        let signed: Signed = postcard::from_bytes(&plain).map_err(|_| SealError::Unreadable)?;
        let body: Body = postcard::from_bytes(&signed.body).map_err(|_| SealError::Unreadable)?;
        let sig: [u8; 64] = signed.sig.try_into().map_err(|_| SealError::Forged)?;
        let certificate = &body.certificate;
        let from = certificate.subject;
        if self.roster.get(from).is_none()
            || from == self.identity.id()
            || !certificate.authentic()
            || !verify(certificate.session, &signed_bytes(&signed.body), &sig)
        {
            return Err(SealError::Forged);
        }
        if !certificate.valid_at((self.clock)()) {
            return Err(SealError::Expired);
        }
        if body.roster != self.roster.digest() {
            return Err(SealError::RosterMismatch);
        }
        if body.to != NodeId::BROADCAST && body.to != self.identity.id() {
            return Err(SealError::NotForUs);
        }
        let message: Message =
            postcard::from_bytes(&body.message).map_err(|_| SealError::Unreadable)?;
        // Checked last so that only authentic packets move the window.
        if !self
            .windows
            .entry(from)
            .or_default()
            .accept(body.boot, body.seq)
        {
            return Err(SealError::Replay);
        }
        Ok((
            from,
            Envelope {
                to: body.to,
                message,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    //! 2026-12-31: window arithmetic, which integration tests cannot reach.
    use super::Window;

    #[test]
    fn accepts_each_sequence_once() {
        let mut w = Window::default();
        assert!(w.accept(1, 5));
        assert!(!w.accept(1, 5));
        assert!(w.accept(1, 3), "reordered packet");
        assert!(!w.accept(1, 3));
    }

    #[test]
    fn forgets_packets_older_than_the_window() {
        let mut w = Window::default();
        assert!(w.accept(1, 100));
        assert!(!w.accept(1, 36));
        assert!(w.accept(1, 37));
        assert!(w.accept(1, 500), "large jump clears the bitmap");
        assert!(w.accept(1, 499));
    }

    #[test]
    fn new_boot_restarts_and_old_boot_is_refused() {
        let mut w = Window::default();
        assert!(w.accept(2, 9));
        assert!(w.accept(3, 1));
        assert!(!w.accept(2, 10));
    }
}
