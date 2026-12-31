//! The fixed list of paired computers and the arithmetic of majority voting.
//!
//! 2026-12-31, Claude (for alvonellos). Why: "odd number of nodes, or give the
//! server 2 points". Idea: with an even count one named computer carries two
//! votes, so two halves of a split can never both reach a majority. alvonellos added
//! "in a deadlock pick the faster one", so by default that computer is the one
//! with the best speed score measured at pairing.

use crate::identity::NodeId;
use serde::{Deserialize, Serialize};

/// One paired computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// Public key.
    pub id: NodeId,
    /// Human-readable name.
    pub name: String,
    /// Higher is faster. Measured once at pairing so everyone compares alike.
    pub speed: u32,
}

impl Member {
    /// Convenience constructor.
    pub fn new(id: NodeId, name: &str, speed: u32) -> Self {
        Member {
            id,
            name: name.to_owned(),
            speed,
        }
    }
}

/// Why a member list was refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RosterError {
    /// No members at all.
    #[error("roster is empty")]
    Empty,
    /// The same key appears twice, or a key is the broadcast ID.
    #[error("duplicate or reserved node id")]
    BadId,
    /// The named tie-breaker is not a member.
    #[error("tie-breaker is not a member")]
    UnknownTiebreaker,
}

/// The agreed cluster membership. Every computer must hold the same one;
/// packets carry [`Roster::digest`] so that a mismatch is rejected.
///
/// ```
/// use glorfindel_net::{identity::NodeId, roster::{Member, Roster}};
/// let m = |n: u8, speed| Member::new(NodeId([n; 32]), "pc", speed);
/// let two = Roster::new(vec![m(1, 10), m(2, 99)], None).unwrap();
/// assert_eq!(two.tiebreaker(), NodeId([2; 32])); // the faster one
/// assert_eq!(two.quorum(), 2);                   // of 3 votes
/// assert_eq!(two.weight(NodeId([2; 32])), 2);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    members: Vec<Member>,
    tiebreaker: NodeId,
}

impl Roster {
    /// Validates and normalises a member list. Order of `members` is irrelevant.
    pub fn new(mut members: Vec<Member>, tiebreaker: Option<NodeId>) -> Result<Self, RosterError> {
        members.sort_by_key(|m| m.id);
        if members.windows(2).any(|w| w[0].id == w[1].id)
            || members.iter().any(|m| m.id == NodeId::BROADCAST)
        {
            return Err(RosterError::BadId);
        }
        let fastest = members
            .iter()
            .max_by_key(|m| (m.speed, m.id))
            .ok_or(RosterError::Empty)?
            .id;
        let tiebreaker = tiebreaker.unwrap_or(fastest);
        if !members.iter().any(|m| m.id == tiebreaker) {
            return Err(RosterError::UnknownTiebreaker);
        }
        Ok(Roster {
            members,
            tiebreaker,
        })
    }

    /// Members in ID order.
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// Looks a member up.
    pub fn get(&self, id: NodeId) -> Option<&Member> {
        self.members.iter().find(|m| m.id == id)
    }

    /// The computer holding the extra vote when the count is even.
    pub fn tiebreaker(&self) -> NodeId {
        self.tiebreaker
    }

    /// Votes held by `id`: 0 for strangers, 2 for the tie-breaker of an
    /// even-sized cluster, otherwise 1.
    pub fn weight(&self, id: NodeId) -> u32 {
        match self.get(id) {
            None => 0,
            Some(_) if id == self.tiebreaker && self.members.len().is_multiple_of(2) => 2,
            Some(_) => 1,
        }
    }

    /// Smallest vote total that is a strict majority.
    pub fn quorum(&self) -> u32 {
        let total: u32 = self.members.iter().map(|m| self.weight(m.id)).sum();
        total / 2 + 1
    }

    /// True if these computers together form a majority.
    pub fn is_quorum<'a>(&self, ids: impl IntoIterator<Item = &'a NodeId>) -> bool {
        let unique: std::collections::BTreeSet<_> = ids.into_iter().collect();
        unique.into_iter().map(|id| self.weight(*id)).sum::<u32>() >= self.quorum()
    }

    /// Fingerprint of keys, speeds and tie-breaker.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("glorfindel-net v1 roster");
        for m in &self.members {
            h.update(&m.id.0);
            h.update(&m.speed.to_le_bytes());
        }
        h.update(&self.tiebreaker.0);
        *h.finalize().as_bytes()
    }
}
