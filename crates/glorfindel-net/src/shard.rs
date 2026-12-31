//! Which computers keep which part of the database.
//!
//! 2026-12-31, Claude (for alvonellos). Why: alvonellos wants a large database split
//! over the machines, two copies of each part, while the server keeps it all.
//! Idea: rendezvous hashing. No table to synchronise, and removing a computer
//! moves only the parts that computer held.

use crate::{identity::NodeId, lookup::FileKey, roster::Roster};

/// The `replicas` computers responsible for `key`.
///
/// ```
/// use glorfindel_net::{identity::NodeId, lookup::FileKey, roster::*, shard::owners};
/// let r = Roster::new((1..=5).map(|n| Member::new(NodeId([n; 32]), "pc", 1)).collect(), None).unwrap();
/// let key = FileKey { size: 10, fast: [3; 32] };
/// assert_eq!(owners(&r, &key, 2).len(), 2);
/// assert_eq!(owners(&r, &key, 99).len(), 5);
/// ```
pub fn owners(roster: &Roster, key: &FileKey, replicas: usize) -> Vec<NodeId> {
    let mut scored: Vec<([u8; 32], NodeId)> = roster
        .members()
        .iter()
        .map(|m| {
            let mut h = blake3::Hasher::new_derive_key("glorfindel-net v1 shard");
            h.update(&m.id.0);
            h.update(&key.size.to_le_bytes());
            h.update(&key.fast);
            (*h.finalize().as_bytes(), m.id)
        })
        .collect();
    scored.sort_unstable_by(|a, b| b.cmp(a));
    scored
        .into_iter()
        .take(replicas)
        .map(|(_, id)| id)
        .collect()
}
