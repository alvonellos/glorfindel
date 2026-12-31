//! Adding a computer to the cluster.
//!
//! 2026-12-31, Claude (for alvonellos). Why: someone has to say which public
//! keys belong. Idea: the first computer shows a 128-bit invite code that is
//! typed or pasted on the others. It proves a join request came from someone who
//! saw the code, and the packet-encryption key is derived from it. The code is
//! long enough that recorded traffic cannot be brute-forced.

use crate::{identity::Identity, identity::NodeId, roster::Member};
use serde::{Deserialize, Serialize};

/// The shared secret of one cluster.
///
/// ```
/// use glorfindel_net::{identity::Identity, pairing::{Invite, JoinRequest}};
/// let invite = Invite::from_bytes([5; 16]);
/// let again: Invite = invite.code().parse().unwrap();
/// let req = JoinRequest::new(&Identity::from_seed([2; 32]), "laptop", 50, &again);
/// assert_eq!(req.admit(&invite).unwrap().name, "laptop");
/// assert!(req.admit(&Invite::from_bytes([6; 16])).is_err());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Invite([u8; 16]);

impl std::fmt::Debug for Invite {
    /// Never prints the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Invite(..)")
    }
}

/// Why pairing failed.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PairError {
    /// The code is not 32 hexadecimal characters.
    #[error("invite code must be 32 hex characters")]
    BadCode,
    /// The request was not made with this invite, or was altered.
    #[error("join request does not match the invite")]
    BadProof,
}

impl Invite {
    /// Wraps stored secret bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Invite(bytes)
    }

    /// A fresh secret from the operating system.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut b = [0; 16];
        getrandom::fill(&mut b)?;
        Ok(Invite(b))
    }

    /// The code to show the user.
    pub fn code(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Key that encrypts cluster traffic.
    pub fn cluster_key(&self) -> [u8; 32] {
        blake3::derive_key("glorfindel-net v1 cluster key", &self.0)
    }

    fn proof(&self, id: NodeId, name: &str, speed: u32) -> [u8; 32] {
        let key = blake3::derive_key("glorfindel-net v1 join", &self.0);
        let mut h = blake3::Hasher::new_keyed(&key);
        h.update(&id.0);
        h.update(&speed.to_le_bytes());
        h.update(name.as_bytes());
        *h.finalize().as_bytes()
    }
}

impl std::str::FromStr for Invite {
    type Err = PairError;

    fn from_str(s: &str) -> Result<Self, PairError> {
        let s = s.trim();
        if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PairError::BadCode);
        }
        let mut out = [0; 16];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| PairError::BadCode)?;
        }
        Ok(Invite(out))
    }
}

/// What a new computer sends to be admitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    /// The joiner.
    pub member: Member,
    proof: [u8; 32],
}

impl JoinRequest {
    /// Builds a request proving knowledge of `invite`.
    pub fn new(identity: &Identity, name: &str, speed: u32, invite: &Invite) -> Self {
        let id = identity.id();
        JoinRequest {
            member: Member::new(id, name, speed),
            proof: invite.proof(id, name, speed),
        }
    }

    /// Checks the proof and returns the member to add to the roster.
    pub fn admit(&self, invite: &Invite) -> Result<Member, PairError> {
        let m = &self.member;
        let want = blake3::Hash::from(invite.proof(m.id, &m.name, m.speed));
        // `blake3::Hash` compares in constant time.
        if want == blake3::Hash::from(self.proof) {
            Ok(m.clone())
        } else {
            Err(PairError::BadProof)
        }
    }
}
