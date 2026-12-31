//! Seals: one small file that stands for a whole finished epoch.
//!
//! When an epoch is full, a file such as `00000000.seal` is written next to it.
//! It holds the Merkle root of the epoch's records and where the hash chain stood
//! before and after, so it also vouches for every epoch before it. A public
//! timestamp on this one file covers the whole history up to that point.
//!
//! NOTE(2026-12-31, owner's decision): one fingerprint per epoch goes on a public
//! chain, never the hashes themselves. A seal shows how many records there are,
//! but no file names, hashes or computer names.
//!
//! NOTE(2026-12-31, Claude): the seal is a file of its own so that the standard
//! OpenTimestamps tools can stamp and check it without knowing this program.
//! Its bytes depend only on the epoch, so a lost seal can be made again exactly
//! and an old timestamp still fits.

use super::{Head, epoch_path};
use crate::error::{Error, Result};
use crate::hashing::hex;
use crate::merkle::Node;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

const FORMAT: &str = "glorfindel epoch seal v1";

/// What a seal file says about its epoch.
///
/// ```
/// use glorfindel_core::ledger::{Check, DEFAULT_EPOCH_BYTES, Event, Ledger};
/// let dir = tempfile::tempdir().unwrap();
/// let mut ledger =
///     Ledger::open(dir.path(), DEFAULT_EPOCH_BYTES, Check::Everything, |_, _| Ok(())).unwrap();
/// ledger.append(vec![Event::Note { text: "hello".into() }]).unwrap();
/// let seal = ledger.seal().unwrap().unwrap();
/// assert_eq!((seal.epoch, seal.records), (0, 1));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seal {
    /// Names the layout of this file.
    pub format: String,
    /// Which epoch this is, counted from 0.
    pub epoch: u32,
    /// How many records the epoch holds.
    pub records: u64,
    /// How many records came before it.
    pub records_before: u64,
    /// The chain's hash before the epoch's first record.
    pub previous: String,
    /// The chain's hash after its last record.
    pub head: String,
    /// Merkle root over the epoch's records, each record being one leaf.
    pub merkle_root: String,
}

impl Seal {
    pub(super) fn new(epoch: u32, before: Head, after: Head, root: Node) -> Self {
        Self {
            format: FORMAT.into(),
            epoch,
            records: after.count - before.count,
            records_before: before.count,
            previous: before.hex(),
            head: after.hex(),
            merkle_root: hex(&root),
        }
    }

    /// Where the seal of an epoch is kept.
    pub fn path(folder: &Path, epoch: u32) -> PathBuf {
        epoch_path(folder, epoch).with_extension("seal")
    }

    /// Write the seal, or compare it with the one already there.
    pub(super) fn save(&self, folder: &Path) -> Result<()> {
        let path = Self::path(folder, self.epoch);
        let io = |e| Error::io(&path, e);
        let bytes = serde_json::to_vec(self)?;
        match fs::read(&path) {
            Ok(found) if found == bytes => return Ok(()),
            Ok(_) => {
                return Err(super::corrupt(
                    self.records_before,
                    format!("epoch {} does not match its seal", self.epoch),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        // Written under another name first, so a crash can't leave half a seal.
        let draft = path.with_extension("seal-draft");
        let mut file = File::create(&draft).map_err(io)?;
        file.write_all(&bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
        fs::rename(&draft, &path).map_err(io)
    }
}
