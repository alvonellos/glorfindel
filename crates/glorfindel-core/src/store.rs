//! The data folder: ledger, index and queue, opened together and kept in step.
//!
//! NOTE(2026-12-31, Claude): the order of writes is what makes a crash safe.
//! The ledger is written first and synced to disk, then the index, then the
//! queue. Whatever a crash cuts off, the ledger is never behind the others, and
//! the next start replays the difference.

use crate::error::{Error, Result};
use crate::hashing::hex;
use crate::index::Index;
use crate::ledger::{Check, DEFAULT_EPOCH_BYTES, Entry, Event, Head, Ledger, Seal};
use crate::queue::Queue;
use std::fs;
use std::path::{Path, PathBuf};

/// How many ledger records are replayed into the index at a time.
const REPLAY_BATCH: usize = 5000;

/// The open data folder.
pub struct Store {
    folder: PathBuf,
    ledger: Ledger,
    /// The search index.
    pub index: Index,
    /// The scan queue.
    pub queue: Queue,
    node: String,
    /// Records that are in the ledger but that the index has not taken yet.
    unindexed: Vec<(Head, Entry)>,
}

impl Store {
    /// Open or create a data folder, checking the ledger and catching the index
    /// up with it.
    ///
    /// ```
    /// use glorfindel_core::{ledger::Event, store::Store};
    /// let dir = tempfile::tempdir().unwrap();
    /// let mut store = Store::open(dir.path()).unwrap();
    /// store.record(vec![Event::Note { text: "first".into() }]).unwrap();
    /// assert_eq!(store.head().count, 1);
    /// ```
    pub fn open(folder: &Path) -> Result<Self> {
        Self::open_with(folder, DEFAULT_EPOCH_BYTES, false)
    }

    /// Open like [`Store::open`], choosing the size at which ledger epochs are
    /// sealed, and whether to check every old epoch as well. A complete check
    /// also leaves a half-written last record where it is.
    pub fn open_with(folder: &Path, epoch_bytes: u64, check_everything: bool) -> Result<Self> {
        create_private_folder(folder)?;
        // The ledger's lock also protects the other files, but the ledger can't
        // be opened first without knowing where the index stands. SQLite copes
        // with a second reader, so looking early is safe.
        let mut index = Index::open(&folder.join("index.sqlite"))?;
        let indexed = index.head()?;
        let known = indexed.map_or(0, |h| h.count);
        let mut waiting: Vec<(Head, Entry)> = Vec::new();
        let check = if check_everything {
            Check::Everything
        } else {
            Check::After(known)
        };
        let mut ledger =
            Ledger::open(&folder.join("ledger"), epoch_bytes, check, |head, entry| {
                if let Some(indexed) = indexed.filter(|i| i.count == head.count)
                    && indexed != head
                {
                    return Err(Error::LedgerRolledBack {
                        reason: format!("record {} is not the one that was indexed", head.count),
                    });
                }
                if head.count > known {
                    waiting.push((head, entry));
                    if waiting.len() >= REPLAY_BATCH {
                        index.apply(&waiting)?;
                        waiting.clear();
                    }
                }
                Ok(())
            })?;
        if ledger.head().count < known {
            return Err(Error::LedgerRolledBack {
                reason: format!(
                    "the index has seen {known} records but the ledger holds {}",
                    ledger.head().count
                ),
            });
        }
        index.apply(&waiting)?;
        // Only now is it certain that no indexed record is among what is moved.
        if !check_everything {
            ledger.repair()?;
        }
        let queue = Queue::open(&folder.join("queue.sqlite"))?;
        let node = node_id(&folder.join("node-id"))?;
        Ok(Self {
            folder: folder.to_owned(),
            ledger,
            index,
            queue,
            node,
            unindexed: Vec::new(),
        })
    }

    /// Delete the index and build it again from the ledger.
    ///
    /// This also accepts a ledger that is shorter than the index remembers, so
    /// it is only ever run when the user asks.
    pub fn rebuild(folder: &Path) -> Result<Self> {
        // Hold the lock while deleting, so that a running scan isn't disturbed.
        // The whole ledger is checked first: if it is damaged, the index may be
        // the only good copy left.
        let lock = Ledger::open(
            &folder.join("ledger"),
            DEFAULT_EPOCH_BYTES,
            Check::Everything,
            |_, _| Ok(()),
        )?;
        for name in ["index.sqlite", "index.sqlite-wal", "index.sqlite-shm"] {
            let path = folder.join(name);
            match fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(Error::io(path, e));
                }
                _ => {}
            }
        }
        drop(lock);
        Self::open(folder)
    }

    /// Record events in the ledger, then in the index.
    pub fn record(&mut self, events: Vec<Event>) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        // If the index failed last time, for example because the disk was full,
        // the records it missed go in first. Skipping them would leave a hole
        // that nothing notices later.
        self.unindexed.extend(self.ledger.append(events)?);
        self.index.apply(&self.unindexed)?;
        self.unindexed.clear();
        Ok(())
    }

    /// Move a half-written last record aside. See [`Ledger::repair`].
    pub fn repair(&mut self) -> Result<()> {
        self.ledger.repair()
    }

    /// Whether the last record was cut short and has not been moved aside yet.
    pub fn torn(&self) -> bool {
        self.ledger.torn()
    }

    /// Where the ledger's chain stands.
    pub fn head(&self) -> Head {
        self.ledger.head()
    }

    /// How many epoch files the ledger is split into.
    pub fn epochs(&self) -> u32 {
        self.ledger.epochs()
    }

    /// Finish the ledger's current epoch now. See [`Ledger::seal`].
    pub fn seal(&mut self) -> Result<Option<Seal>> {
        self.ledger.seal()
    }

    /// The seal files of all finished epochs, oldest first.
    pub fn seals(&self) -> Vec<PathBuf> {
        self.ledger.seals()
    }

    /// Where a half-written record was put, if the last run was cut short.
    pub fn recovered(&self) -> Option<&Path> {
        self.ledger.recovered()
    }

    /// The data folder.
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// Random identifier of this installation.
    pub fn node(&self) -> &str {
        &self.node
    }
}

/// The ledger lists every file on the computer, so other users shouldn't read it.
fn create_private_folder(folder: &Path) -> Result<()> {
    if folder.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(folder).map_err(|e| Error::io(folder, e))
}

/// A new random identifier.
pub fn random_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| Error::Config(format!("no random numbers: {e}")))?;
    Ok(hex(&bytes))
}

/// Read this installation's identifier, creating it the first time.
///
/// NOTE(2026-12-31, Claude): the owner suggested a MAC address or hardware ID.
/// Those can be copied, change with a new network card, and identify a person if
/// ever published. A random number has none of those problems. Step 3 replaces it
/// with a key pair, which can also prove itself to other computers.
fn node_id(path: &Path) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(text) if text.trim().len() == 32 => Ok(text.trim().to_owned()),
        Ok(_) => Err(Error::Config(format!("{} is damaged", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let id = random_id()?;
            fs::write(path, &id).map_err(|e| Error::io(path, e))?;
            Ok(id)
        }
        Err(e) => Err(Error::io(path, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gone(n: usize) -> Event {
        Event::Gone {
            path: format!("/{n}"),
        }
    }

    fn skipped(n: usize) -> Event {
        let reason = crate::ledger::SkipReason::CloudOnly;
        Event::Skipped {
            path: format!("/{n}"),
            reason,
        }
    }

    #[test]
    fn a_lost_index_is_rebuilt_from_the_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        // More than one replay batch, to cover the joins between batches.
        store
            .record((0..REPLAY_BATCH + 10).map(skipped).collect())
            .unwrap();
        store.record(vec![gone(0)]).unwrap();
        store.record(vec![]).unwrap();
        let (before, node) = (store.index.merkle_root().unwrap(), store.node().to_owned());
        assert_eq!(before.0, REPLAY_BATCH as u64 + 9);
        drop(store);
        let store = Store::rebuild(dir.path()).unwrap();
        assert_eq!(store.index.merkle_root().unwrap(), before);
        assert_eq!(store.node(), node);
        assert_eq!(store.folder(), dir.path());
        assert_eq!(store.epochs(), 1);
    }

    #[test]
    fn an_index_that_fell_behind_catches_up() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        store.record(vec![skipped(1)]).unwrap();
        // As if the power went out between the two writes.
        store.ledger.append(vec![skipped(2)]).unwrap();
        assert!(store.index.file("/2").unwrap().is_none());
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        assert!(store.index.file("/2").unwrap().is_some());
        assert_eq!(store.index.head().unwrap().unwrap(), store.head());
    }

    #[test]
    fn a_full_check_finds_what_a_quick_start_skips() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open_with(dir.path(), 1, false).unwrap();
        (0..3).for_each(|n| store.record(vec![skipped(n)]).unwrap());
        assert_eq!(store.epochs(), 3);
        drop(store);
        let old = dir.path().join("ledger/00000000.gfl");
        let mut bytes = fs::read(&old).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&old, bytes).unwrap();
        Store::open(dir.path()).unwrap();
        let full = Store::open_with(dir.path(), 1, true);
        assert!(matches!(full, Err(Error::LedgerCorrupt { seq: 0, .. })));
    }

    #[test]
    fn a_ledger_with_its_end_cut_off_is_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger/00000000.gfl");
        let mut store = Store::open(dir.path()).unwrap();
        store.record(vec![skipped(1)]).unwrap();
        let shorter = fs::read(&path).unwrap();
        store.record(vec![skipped(2)]).unwrap();
        drop(store);
        fs::write(&path, &shorter).unwrap();
        let cut = Store::open(dir.path());
        assert!(matches!(cut, Err(Error::LedgerRolledBack { .. })));

        // The same length with a different ending is noticed too.
        let mut other = Store::rebuild(dir.path()).unwrap();
        other.record(vec![skipped(3)]).unwrap();
        drop(other);
        let forked = fs::read(&path).unwrap();
        fs::write(&path, &shorter).unwrap();
        let mut third = Store::rebuild(dir.path()).unwrap();
        third.record(vec![skipped(4)]).unwrap();
        drop(third);
        fs::write(&path, forked).unwrap();
        let swapped = Store::open(dir.path());
        assert!(matches!(swapped, Err(Error::LedgerRolledBack { .. })));
    }

    #[test]
    fn a_damaged_length_never_costs_good_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger/00000000.gfl");
        let mut store = Store::open(dir.path()).unwrap();
        store.record((0..100).map(skipped).collect()).unwrap();
        drop(store);
        let good = fs::read(&path).unwrap();
        // The second byte of the first record's length: it now claims to reach
        // past the end of the file, just as an unfinished record would.
        let mut bad = good.clone();
        bad[65] ^= 0x7f;
        fs::write(&path, &bad).unwrap();
        for result in [
            Store::open(dir.path()),
            Store::open_with(dir.path(), DEFAULT_EPOCH_BYTES, true),
            Store::rebuild(dir.path()),
        ] {
            assert!(matches!(result, Err(Error::LedgerCorrupt { seq: 0, .. })));
            assert_eq!(fs::read(&path).unwrap(), bad, "the file was changed");
        }
        fs::write(&path, &good).unwrap();
        // The failed rebuild kept the index.
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(store.index.totals().unwrap().files, 100);
    }

    #[test]
    fn an_unfinished_record_is_moved_only_if_the_index_never_saw_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger/00000000.gfl");
        let mut store = Store::open(dir.path()).unwrap();
        store.record(vec![skipped(1)]).unwrap();
        let first = fs::read(&path).unwrap().len();
        store.record(vec![skipped(2)]).unwrap();
        drop(store);
        let whole = fs::read(&path).unwrap();
        let cut = &whole[..whole.len() - 40];
        fs::write(&path, cut).unwrap();
        // The index has seen both records, so this is a loss and not a crash.
        let lost = Store::open(dir.path());
        assert!(matches!(lost, Err(Error::LedgerRolledBack { .. })));
        assert_eq!(fs::read(&path).unwrap(), cut);
        // Without an index it looks like a crash. Checking alone moves nothing.
        fs::remove_file(dir.path().join("index.sqlite")).unwrap();
        let checked = Store::open_with(dir.path(), DEFAULT_EPOCH_BYTES, true).unwrap();
        assert!(checked.torn() && checked.recovered().is_none());
        assert_eq!(fs::read(&path).unwrap(), cut);
        drop(checked);
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(fs::read(store.recovered().unwrap()).unwrap(), &cut[first..]);
        assert!(!store.torn());
    }

    #[test]
    fn what_the_index_missed_goes_in_with_the_next_record() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let other = rusqlite::Connection::open(dir.path().join("index.sqlite")).unwrap();
        other
            .execute_batch(
                "CREATE TRIGGER broken BEFORE INSERT ON file
                 BEGIN SELECT RAISE(ABORT, 'as if the disk were full'); END",
            )
            .unwrap();
        assert!(matches!(store.record(vec![skipped(1)]), Err(Error::Sql(_))));
        other.execute_batch("DROP TRIGGER broken").unwrap();
        store.record(vec![skipped(2)]).unwrap();
        assert_eq!(store.index.totals().unwrap().files, 2);
        assert_eq!(store.index.head().unwrap().unwrap(), store.head());
    }

    #[test]
    fn a_malformed_event_never_reaches_the_ledger() {
        use crate::verdict::{Opinion, State};
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        for sha256 in ["not a hash", "abcd", ""] {
            let bad = Event::Verdict(Opinion {
                sha256: sha256.into(),
                source: "vt".into(),
                state: State::Known,
                detail: String::new(),
                license: String::new(),
                checked: 0,
            });
            let refused = store.record(vec![skipped(1), bad]);
            assert!(matches!(refused, Err(Error::InvalidEvent(_))));
        }
        let endless = Event::ScanFinished {
            scan: "s".into(),
            files: u64::MAX,
            merkle_root: String::new(),
        };
        assert!(store.record(vec![endless]).is_err());
        assert_eq!(store.head().count, 0);
        drop(store);
        Store::open(dir.path()).unwrap();
    }

    #[test]
    fn damaged_identity_and_busy_folders_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        assert!(store.recovered().is_none());
        assert!(matches!(Store::open(dir.path()), Err(Error::Locked(_))));
        assert!(matches!(Store::rebuild(dir.path()), Err(Error::Locked(_))));
        drop(store);
        fs::write(dir.path().join("node-id"), "short").unwrap();
        assert!(matches!(Store::open(dir.path()), Err(Error::Config(_))));
        assert_ne!(random_id().unwrap(), random_id().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("a/b");
        Store::open(&folder).unwrap();
        assert_eq!(
            folder.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
