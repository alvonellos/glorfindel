//! Per-computer identity: an Ed25519 key pair whose public half is the node ID.
//!
//! 2026-12-31, Claude (for alvonellos). Why: MAC addresses, hardware IDs and
//! clock differences are all public or forgeable, so they cannot prove who sent
//! a packet. A private key that never leaves the machine can.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt;

/// A node's public key. Ordered so it can serve as the last tie-breaker.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    /// The all-zero ID, used on the wire to mean "everyone".
    pub const BROADCAST: NodeId = NodeId([0; 32]);
}

impl fmt::Debug for NodeId {
    /// Short form, enough to tell five machines apart in a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// A private signing key.
///
/// The 32-byte seed is secret. Storing it (DPAPI, Keychain, Secret Service) is
/// the caller's job; this crate never writes it to disk.
///
/// ```
/// use glorfindel_net::identity::{verify, Identity};
/// let a = Identity::from_seed([1; 32]);
/// let sig = a.sign(b"hello");
/// assert!(verify(a.id(), b"hello", &sig));
/// assert!(!verify(a.id(), b"hellO", &sig));
/// ```
#[derive(Clone)]
pub struct Identity(SigningKey);

impl Identity {
    /// Builds an identity from a stored seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Identity(SigningKey::from_bytes(&seed))
    }

    /// Creates a new seed from the operating system's random generator.
    pub fn random_seed() -> Result<[u8; 32], getrandom::Error> {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed)?;
        Ok(seed)
    }

    /// The public node ID.
    pub fn id(&self) -> NodeId {
        NodeId(self.0.verifying_key().to_bytes())
    }

    /// Signs `data`.
    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        self.0.sign(data).to_bytes()
    }
}

/// Checks a signature; any malformed key or signature is simply `false`.
pub fn verify(id: NodeId, data: &[u8], sig: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(&id.0)
        .map(|k| k.verify_strict(data, &Signature::from_bytes(sig)).is_ok())
        .unwrap_or(false)
}
