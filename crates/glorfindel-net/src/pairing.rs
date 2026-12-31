//! Adding a computer to the cluster.
//!
//! 2026-12-31, Claude (for alvonellos). Why: someone has to say which public
//! keys belong. Idea: the first computer shows a 128-bit invite code that is
//! typed or pasted on the others. It proves a join request came from someone who
//! saw the code, and the packet-encryption key is derived from it. The code is
//! long enough that recorded traffic cannot be brute-forced.

use crate::{
    identity::Identity,
    identity::NodeId,
    roster::{Member, Roster},
};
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

/// Longest computer name accepted from the network.
pub const MAX_NAME: usize = 64;
/// First bytes of a join request datagram.
pub const JOIN_MAGIC: &[u8; 4] = b"GLFJ";
/// First bytes of a welcome datagram.
pub const WELCOME_MAGIC: &[u8; 4] = b"GLFW";

/// The member list sent back to a newcomer, proven with the invite.
///
/// ```
/// use glorfindel_net::{identity::Identity, pairing::{Invite, Welcome}, roster::*};
/// let invite = Invite::from_bytes([1; 16]);
/// let me = Member::new(Identity::from_seed([2; 32]).id(), "desk", 1);
/// let roster = Roster::new(vec![me], None).unwrap();
/// let bytes = Welcome::new(&roster, &invite).to_datagram();
/// assert_eq!(Welcome::open(&bytes, &invite).unwrap(), roster);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    roster: Roster,
    proof: [u8; 32],
}

fn roster_proof(roster: &Roster, invite: &Invite) -> blake3::Hash {
    let key = blake3::derive_key("glorfindel-net v1 welcome", &invite.0);
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(&roster.digest());
    for m in roster.members() {
        h.update(&(m.name.len() as u64).to_le_bytes());
        h.update(m.name.as_bytes());
    }
    h.finalize()
}

impl Welcome {
    /// Signs the roster with the invite.
    pub fn new(roster: &Roster, invite: &Invite) -> Self {
        Welcome {
            roster: roster.clone(),
            proof: *roster_proof(roster, invite).as_bytes(),
        }
    }

    /// The bytes to put on the network.
    pub fn to_datagram(&self) -> Vec<u8> {
        let body = postcard::to_stdvec(self).unwrap_or_default();
        [&WELCOME_MAGIC[..], &body].concat()
    }

    /// Checks a received datagram and returns a re-validated roster.
    pub fn open(datagram: &[u8], invite: &Invite) -> Result<Roster, PairError> {
        let body = datagram
            .strip_prefix(WELCOME_MAGIC)
            .ok_or(PairError::BadProof)?;
        let w: Welcome = postcard::from_bytes(body).map_err(|_| PairError::BadProof)?;
        // Rebuild so that a hostile list cannot bypass the roster rules.
        let roster = Roster::new(w.roster.members().to_vec(), Some(w.roster.tiebreaker()))
            .map_err(|_| PairError::BadProof)?;
        if roster_proof(&roster, invite) == blake3::Hash::from(w.proof) {
            Ok(roster)
        } else {
            Err(PairError::BadProof)
        }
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

    /// The bytes to put on the network.
    pub fn to_datagram(&self) -> Vec<u8> {
        let body = postcard::to_stdvec(self).unwrap_or_default();
        [&JOIN_MAGIC[..], &body].concat()
    }

    /// Reads a datagram made by [`JoinRequest::to_datagram`].
    pub fn from_datagram(datagram: &[u8]) -> Option<Self> {
        let request: Self = postcard::from_bytes(datagram.strip_prefix(JOIN_MAGIC)?).ok()?;
        (request.member.name.len() <= MAX_NAME).then_some(request)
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
