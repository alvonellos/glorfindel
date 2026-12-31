//! What computers tell each other about files, and how far to believe it.
//!
//! 2026-12-31, Claude (for alvonellos). Why: lookup order is own cache, server,
//! other computers, then compute the full hash and broadcast it. Two traps:
//! (1) the fast key only covers the head, middle, tail and size, so an attacker
//! can craft two different files that share it; (2) a compromised peer can lie.
//! Idea: fail closed. Bad news is believed from anyone; "clean" is believed
//! only from the current leader, and even then only once the full SHA-256
//! matches.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Cheap identity of a file: size plus a hash of three samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileKey {
    /// File length in bytes.
    pub size: u64,
    /// BLAKE3 of the sampled bytes.
    pub fast: [u8; 32],
}

/// Judgement about a file. Ordered from least to most alarming.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum Verdict {
    /// Known good according to a trusted source.
    Clean,
    /// Seen before but not judged. Never counts as safe.
    #[default]
    Unknown,
    /// Something is off.
    Suspicious,
    /// Known bad.
    Malicious,
}

/// Everything shared about one file. Paths are deliberately absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Fast key.
    pub key: FileKey,
    /// Full SHA-256.
    pub sha256: [u8; 32],
    /// Current judgement.
    pub verdict: Verdict,
}

impl Record {
    /// Downgrades "clean" from anyone who is not the leader.
    ///
    /// ```
    /// use glorfindel_net::lookup::{FileKey, Record, Verdict};
    /// let r = Record { key: FileKey { size: 1, fast: [0; 32] }, sha256: [1; 32],
    ///                  verdict: Verdict::Clean };
    /// assert_eq!(r.clone().vetted(false).verdict, Verdict::Unknown);
    /// assert_eq!(r.vetted(true).verdict, Verdict::Clean);
    /// ```
    pub fn vetted(mut self, from_leader: bool) -> Self {
        if !from_leader && self.verdict == Verdict::Clean {
            self.verdict = Verdict::Unknown;
        }
        self
    }
}

/// Where an answer came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// This computer's cache.
    Local,
    /// The leader.
    Server,
    /// Another computer.
    Peer,
}

/// The result of a lookup that found something.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// Records sharing the fast key (several means a partial-hash collision).
    pub records: Vec<Record>,
    /// Who answered.
    pub source: Source,
}

impl Resolution {
    /// True if the file may be flagged without reading all of it. A clean or
    /// unknown answer always requires the full hash.
    pub fn alarming(&self) -> bool {
        self.records
            .iter()
            .any(|r| r.verdict >= Verdict::Suspicious)
    }

    /// The verdict for a file whose full hash is `sha256`.
    pub fn confirmed(&self, sha256: &[u8; 32]) -> Option<Verdict> {
        self.records
            .iter()
            .find(|r| &r.sha256 == sha256)
            .map(|r| r.verdict)
    }
}

/// Storage the node consults; the SQLite index implements this.
pub trait HashCache {
    /// All records with this fast key.
    fn get(&self, key: &FileKey) -> Vec<Record>;
    /// Adds or updates one record, identified by `(key, sha256)`.
    fn put(&mut self, record: Record);
}

/// In-memory cache. Keeps the most alarming verdict ever seen for a file unless
/// the update is authoritative, which [`crate::node::Node`] decides.
#[derive(Clone, Debug, Default)]
pub struct MemCache(BTreeMap<FileKey, Vec<Record>>);

impl HashCache for MemCache {
    fn get(&self, key: &FileKey) -> Vec<Record> {
        self.0.get(key).cloned().unwrap_or_default()
    }

    fn put(&mut self, record: Record) {
        let list = self.0.entry(record.key).or_default();
        let room = list.len() < MAX_PER_KEY;
        match list.iter_mut().find(|r| r.sha256 == record.sha256) {
            Some(r) => r.verdict = record.verdict,
            // Bounded so a hostile peer cannot grow one key without limit.
            None if room => list.push(record),
            // Full: junk must not be able to shut out a worse verdict.
            None => {
                if let Some(mildest) = list.iter_mut().min_by_key(|r| r.verdict)
                    && record.verdict > mildest.verdict
                {
                    *mildest = record;
                }
            }
        }
    }
}

/// Most records kept or sent for one fast key.
pub const MAX_PER_KEY: usize = 8;
