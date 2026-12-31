//! The ledger: an append-only, hash-chained history that is the single source
//! of truth.
//!
//! Each record's hash covers the record and the hash before it, so changing any
//! old record breaks every hash after it. The history is split into files called
//! epochs. Once an epoch is full it is sealed and never written again.
//!
//! ```text
//! 00000000.gfl   header, record, record, ...   (sealed)
//! 00000000.seal  what the finished epoch adds up to
//! 00000001.gfl   header, record, ...           (growing)
//!
//! header   "GLORFLED", version (u32), epoch (u32), records so far (u64),
//!          last hash of the epoch before (32 bytes), 8 zero bytes
//! record   length (u32), JSON, BLAKE3(previous hash, number, length, JSON)
//! ```
//!
//! **What this does and doesn't prove.** It catches damage, edits, and, together
//! with the index, records cut off the end. Someone who can rewrite these files
//! *and* the index can still forge a consistent history. Only copies on other
//! computers, or a published hash, can catch that. That comes in step 3.
//!
//! NOTE(2026-12-31, Claude): the owner's specification names LedgerKV. The
//! published `ledger-kv` crate loads every record into memory (an estimated
//! 40 GB or more at 100 million records) and has had one release, in 2023. These
//! files keep the idea and use constant memory. JSON was chosen over a compact
//! binary encoding so that records stay readable and auditable without this
//! program, and so that later versions can add fields.
//!
//! NOTE(2026-12-31, owner's request): epochs keep any one file from growing too
//! big. Sealed epochs never change, so they are also easy to back up, share
//! between computers, or publish.

mod event;
mod seal;

pub use event::{Entry, Event, SkipReason};
pub use seal::Seal;

use crate::error::{Error, Result};
use crate::hashing::hex;
use crate::merkle;
use crate::meta::now;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A link in the hash chain.
pub type ChainHash = [u8; 32];

const MAGIC: &[u8; 8] = b"GLORFLED";
const VERSION: u32 = 1;
const HEADER: usize = 64;
const CONTEXT: &str = "glorfindel 2026-12-31 ledger chain v1";

/// Longest record accepted. Anything longer in the file is damage.
pub const MAX_RECORD: usize = 1024 * 1024;

/// An epoch is sealed once it reaches this size. It stays below GitHub's 100 MB
/// limit for one file, in case sealed epochs are ever kept there.
pub const DEFAULT_EPOCH_BYTES: u64 = 64 * 1024 * 1024;

/// Where the chain stands: how many records, and the hash of the last one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// Number of records.
    pub count: u64,
    /// Hash of the newest record.
    pub hash: ChainHash,
}

impl Head {
    /// The position before the first record.
    pub fn genesis() -> Self {
        Self {
            count: 0,
            hash: blake3::derive_key(CONTEXT, b"genesis"),
        }
    }

    fn next(&self, payload: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(CONTEXT);
        hasher.update(&self.hash);
        hasher.update(&self.count.to_le_bytes());
        hasher.update(&(payload.len() as u32).to_le_bytes());
        hasher.update(payload);
        Self {
            count: self.count + 1,
            hash: *hasher.finalize().as_bytes(),
        }
    }

    /// The hash in hex, for showing to people.
    pub fn hex(&self) -> String {
        hex(&self.hash)
    }

    fn header(&self, epoch: u32) -> [u8; HEADER] {
        let mut out = [0; HEADER];
        out[..8].copy_from_slice(MAGIC);
        out[8..12].copy_from_slice(&VERSION.to_le_bytes());
        out[12..16].copy_from_slice(&epoch.to_le_bytes());
        out[16..24].copy_from_slice(&self.count.to_le_bytes());
        out[24..56].copy_from_slice(&self.hash);
        out
    }

    /// Read the position back out of a header, if it is one.
    fn from_header(bytes: &[u8], epoch: u32) -> Option<Self> {
        let count = u64::from_le_bytes(bytes.get(16..24)?.try_into().ok()?);
        let hash = bytes.get(24..56)?.try_into().ok()?;
        let head = Self { count, hash };
        (bytes == head.header(epoch)).then_some(head)
    }
}

/// How much of the history to check when opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// Every record ever written.
    Everything,
    /// Only the epochs holding this record number and later ones. Sealed epochs
    /// before that are left unread, so opening stays quick however long the
    /// history is.
    After(u64),
}

/// An open ledger. Only one process can hold it at a time.
#[derive(Debug)]
pub struct Ledger {
    folder: PathBuf,
    file: File,
    epoch: u32,
    epoch_bytes: u64,
    /// Where the chain stood when the current epoch began.
    start: Head,
    head: Head,
    /// Merkle tree over the current epoch's records.
    tree: merkle::Builder,
    end: u64,
    /// Whether a half-written record still follows the last good one.
    torn: bool,
    recovered: Option<PathBuf>,
    _lock: File,
}

/// What reading one record found.
enum Frame {
    Record(Vec<u8>, ChainHash),
    End,
    /// The file stops partway through a record, as after a power cut.
    Torn,
}

fn epoch_path(folder: &Path, epoch: u32) -> PathBuf {
    folder.join(format!("{epoch:08}.gfl"))
}

/// Read as much of an epoch's header as there is.
fn read_header(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(HEADER as u64).read_to_end(&mut bytes))
        .map_err(|e| Error::io(path, e))?;
    Ok(bytes)
}

impl Ledger {
    /// Open or create the ledger in `folder` and check its hash chain.
    ///
    /// `visit` sees every checked record in order, with the chain's position
    /// just after that record.
    ///
    /// Opening never removes anything. A half-written final record, left by a
    /// crash or power cut, stays until [`Ledger::repair`] or the next append.
    ///
    /// ```
    /// use glorfindel_core::ledger::{Check, DEFAULT_EPOCH_BYTES, Event, Ledger};
    /// let dir = tempfile::tempdir().unwrap();
    /// let open = |seen: &mut u32| {
    ///     Ledger::open(dir.path(), DEFAULT_EPOCH_BYTES, Check::Everything, |_, _| {
    ///         *seen += 1;
    ///         Ok(())
    ///     })
    ///     .unwrap()
    /// };
    /// let mut seen = 0;
    /// open(&mut seen).append(vec![Event::Note { text: "hello".into() }]).unwrap();
    /// open(&mut seen);
    /// assert_eq!(seen, 1);
    /// ```
    pub fn open(
        folder: &Path,
        epoch_bytes: u64,
        check: Check,
        mut visit: impl FnMut(Head, Entry) -> Result<()>,
    ) -> Result<Self> {
        std::fs::create_dir_all(folder).map_err(|e| Error::io(folder, e))?;
        let lock = lock(folder)?;
        let epochs = count_epochs(folder)?;
        let (mut epoch, mut head) = start_of_check(folder, epochs, check)?;
        let last = epochs.saturating_sub(1);
        loop {
            let path = epoch_path(folder, epoch);
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(epoch == last)
                .truncate(false)
                .open(&path)
                .map_err(|e| Error::io(&path, e))?;
            let start = head;
            let checked = check_epoch(&mut file, &path, epoch, start, epoch == last, &mut visit)?;
            head = checked.head;
            if epoch < last {
                Seal::new(epoch, start, head, checked.tree.root()).save(folder)?;
                epoch += 1;
                continue;
            }
            return Ok(Self {
                folder: folder.to_owned(),
                file,
                epoch,
                epoch_bytes,
                start,
                head,
                tree: checked.tree,
                end: checked.end,
                torn: checked.torn,
                recovered: None,
                _lock: lock,
            });
        }
    }

    /// Move a half-written final record, if there is one, to a separate `.torn`
    /// file. It is never simply deleted.
    ///
    /// NOTE(2026-12-31, Claude): this used to happen while opening, before
    /// anyone had compared the ledger with the index. One damaged byte could
    /// then cut off good records, even during a check.
    pub fn repair(&mut self) -> Result<()> {
        if self.torn {
            self.set_torn_tail_aside()
                .map_err(|e| Error::io(&self.folder, e))?;
            self.torn = false;
        }
        Ok(())
    }

    /// Whether a half-written record follows the last good one.
    pub fn torn(&self) -> bool {
        self.torn
    }

    fn set_torn_tail_aside(&mut self) -> std::io::Result<()> {
        let mut tail = Vec::new();
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.read_to_end(&mut tail)?;
        let name = format!("{:08}.{}.torn", self.epoch, now());
        let aside = self.folder.join(name);
        let mut copy = File::create(&aside)?;
        copy.write_all(&tail)?;
        copy.sync_all()?;
        self.file.set_len(self.end)?;
        self.file.sync_all()?;
        self.recovered = Some(aside);
        Ok(())
    }

    /// Finish the current epoch now, however small it is, and start the next.
    /// Returns its seal, or `None` if the epoch holds no records.
    ///
    /// The seal is written before the next epoch exists. After a crash between
    /// the two, the epoch is simply sealed again.
    pub fn seal(&mut self) -> Result<Option<Seal>> {
        self.repair()?;
        if self.head.count == self.start.count {
            return Ok(None);
        }
        let seal = Seal::new(self.epoch, self.start, self.head, self.tree.root());
        // A seal without a next epoch was left by a crash and may be out of date.
        let _ = std::fs::remove_file(Seal::path(&self.folder, self.epoch));
        seal.save(&self.folder)?;
        self.next_epoch()?;
        Ok(Some(seal))
    }

    fn next_epoch(&mut self) -> Result<()> {
        let epoch = self.epoch + 1;
        let path = epoch_path(&self.folder, epoch);
        let io = |e| Error::io(&path, e);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .map_err(io)?;
        file.write_all(&self.head.header(epoch)).map_err(io)?;
        file.sync_all().map_err(io)?;
        self.file = file;
        self.epoch = epoch;
        self.start = self.head;
        self.tree = merkle::Builder::default();
        self.end = HEADER as u64;
        Ok(())
    }

    /// Add events and wait until they are safely on disk.
    ///
    /// Returns each stored entry with the chain's position after it.
    pub fn append(&mut self, events: Vec<Event>) -> Result<Vec<(Head, Entry)>> {
        events.iter().try_for_each(Event::validate)?;
        self.repair()?;
        let mut bytes = Vec::new();
        let mut stored = Vec::with_capacity(events.len());
        let mut leaves = Vec::with_capacity(events.len());
        let mut head = self.head;
        let time = now();
        for event in events {
            let entry = Entry { time, event };
            let payload = serde_json::to_vec(&entry)?;
            if payload.len() > MAX_RECORD {
                return Err(Error::io(
                    &self.folder,
                    std::io::Error::other("record is too long for the ledger"),
                ));
            }
            head = head.next(&payload);
            leaves.push(merkle::leaf(&payload));
            bytes.extend((payload.len() as u32).to_le_bytes());
            bytes.extend(&payload);
            bytes.extend(head.hash);
            stored.push((head, entry));
        }
        if self.end >= self.epoch_bytes {
            self.seal()?;
        }
        let written = self
            .file
            .seek(SeekFrom::Start(self.end))
            .and_then(|_| self.file.write_all(&bytes))
            .and_then(|()| self.file.sync_data());
        if let Err(e) = written {
            // For example a full disk. Cut back to the last good record so that
            // the next attempt starts cleanly.
            let _ = self.file.set_len(self.end);
            return Err(Error::io(&self.folder, e));
        }
        leaves.into_iter().for_each(|leaf| self.tree.push(leaf));
        self.head = head;
        self.end += bytes.len() as u64;
        Ok(stored)
    }

    /// Where the chain stands now.
    pub fn head(&self) -> Head {
        self.head
    }

    /// How many epoch files there are.
    pub fn epochs(&self) -> u32 {
        self.epoch + 1
    }

    /// The seal files of all finished epochs, oldest first. Seals deleted by
    /// someone are missing here until the next full check makes them again.
    pub fn seals(&self) -> Vec<PathBuf> {
        (0..self.epoch)
            .map(|epoch| Seal::path(&self.folder, epoch))
            .filter(|path| path.is_file())
            .collect()
    }

    /// Where a half-written final record was put, if there was one.
    pub fn recovered(&self) -> Option<&Path> {
        self.recovered.as_deref()
    }
}

/// Take the lock. It is a separate file, so that backup programs can still read
/// the epochs while a scan runs.
fn lock(folder: &Path) -> Result<File> {
    let path = folder.join("lock");
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| Error::io(&path, e))?;
    // On Unix, a program being started elsewhere in this process holds a copy of
    // the lock for a moment. Waiting briefly tells that apart from a real rival.
    for _ in 0..50 {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
            Err(TryLockError::Error(e)) => return Err(Error::io(path, e)),
        }
    }
    Err(Error::Locked(folder.to_owned()))
}

/// Count the epoch files and make sure none is missing in between.
fn count_epochs(folder: &Path) -> Result<u32> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(|e| Error::io(folder, e))? {
        let name = entry.map_err(|e| Error::io(folder, e))?.file_name();
        let number = name
            .to_str()
            .and_then(|name| name.strip_suffix(".gfl"))
            .and_then(|stem| stem.parse::<u32>().ok());
        found.extend(number);
    }
    found.sort_unstable();
    for (expected, epoch) in (0u32..).zip(&found) {
        if expected != *epoch {
            return Err(corrupt(
                0,
                format!("epoch file {expected:08}.gfl is missing"),
            ));
        }
    }
    Ok(found.len() as u32)
}

/// Find the newest epoch from which nothing the caller wants is skipped.
fn start_of_check(folder: &Path, epochs: u32, check: Check) -> Result<(u32, Head)> {
    if let Check::After(count) = check {
        for epoch in (1..epochs).rev() {
            let header = read_header(&epoch_path(folder, epoch))?;
            if let Some(head) = Head::from_header(&header, epoch).filter(|h| h.count < count) {
                return Ok((epoch, head));
            }
        }
    }
    Ok((0, Head::genesis()))
}

/// What checking one epoch found.
struct Checked {
    /// The chain's position after the epoch.
    head: Head,
    /// How many of the file's bytes are good.
    end: u64,
    /// Whether a half-written record follows them.
    torn: bool,
    /// Merkle tree over the epoch's records.
    tree: merkle::Builder,
}

fn check_epoch(
    file: &mut File,
    path: &Path,
    epoch: u32,
    mut head: Head,
    last: bool,
    visit: &mut impl FnMut(Head, Entry) -> Result<()>,
) -> Result<Checked> {
    let io = |e| Error::io(path, e);
    let expected = head.header(epoch);
    let mut end = HEADER as u64;
    let mut tree = merkle::Builder::default();
    let found = read_header(path)?;
    if last && found.len() < HEADER && expected.starts_with(&found) {
        // Either new, or its very first write was cut short.
        file.write_all(&expected).map_err(io)?;
        file.sync_all().map_err(io)?;
        return Ok(Checked {
            head,
            end,
            torn: false,
            tree,
        });
    }
    if found != expected {
        let reason = format!("epoch {epoch} does not start where the one before it ended");
        return Err(corrupt(head.count, reason));
    }
    file.seek(SeekFrom::Start(end)).map_err(io)?;
    let mut reader = BufReader::with_capacity(1 << 20, file);
    loop {
        let frame = read_frame(&mut reader).map_err(|e| match e {
            FrameError::Io(e) => io(e),
            FrameError::Corrupt(reason) => corrupt(head.count, reason),
        })?;
        match frame {
            Frame::Torn if !last => {
                return Err(corrupt(head.count, "a sealed epoch is incomplete"));
            }
            Frame::Torn if !unfinished(path, end)? => {
                return Err(corrupt(head.count, "the record length is damaged"));
            }
            Frame::End | Frame::Torn => {
                return Ok(Checked {
                    head,
                    end,
                    torn: matches!(frame, Frame::Torn),
                    tree,
                });
            }
            Frame::Record(payload, stored) => {
                let next = head.next(&payload);
                if next.hash != stored {
                    let reason = "its hash does not match its contents and history";
                    return Err(corrupt(head.count, reason));
                }
                tree.push(merkle::leaf(&payload));
                visit(next, serde_json::from_slice(&payload)?)?;
                head = next;
                end += 4 + payload.len() as u64 + 32;
            }
        }
    }
}

/// Whether the bytes after the last good record are really a record that was cut
/// short, and not whole records behind a damaged length.
///
/// Records are JSON, so a record that was cut short is unfinished JSON. If the
/// JSON is complete, its length must match the one written in front of it.
fn unfinished(path: &Path, end: u64) -> Result<bool> {
    let mut tail = Vec::new();
    File::open(path)
        .and_then(|mut file| {
            file.seek(SeekFrom::Start(end))?;
            file.read_to_end(&mut tail)
        })
        .map_err(|e| Error::io(path, e))?;
    let Some((length, body)) = tail.split_first_chunk::<4>() else {
        return Ok(true);
    };
    // Some file systems leave zeros where data had not arrived yet.
    let written = body.iter().rposition(|b| *b != 0).map_or(0, |at| at + 1);
    let mut json =
        serde_json::Deserializer::from_slice(&body[..written]).into_iter::<serde::de::IgnoredAny>();
    Ok(match json.next() {
        None => true,
        Some(Err(e)) => e.is_eof(),
        Some(Ok(_)) => json.byte_offset() == u32::from_le_bytes(*length) as usize,
    })
}

fn corrupt(seq: u64, reason: impl Into<String>) -> Error {
    Error::LedgerCorrupt {
        seq,
        reason: reason.into(),
    }
}

enum FrameError {
    Io(std::io::Error),
    Corrupt(&'static str),
}

/// Read as many bytes as there are, up to the buffer's size.
fn fill(reader: &mut impl Read, buffer: &mut [u8]) -> std::result::Result<usize, FrameError> {
    let mut have = 0;
    while have < buffer.len() {
        match reader.read(&mut buffer[have..]) {
            Ok(0) => break,
            Ok(n) => have += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(have)
}

fn read_frame(reader: &mut impl Read) -> std::result::Result<Frame, FrameError> {
    let mut length = [0; 4];
    match fill(reader, &mut length)? {
        0 => return Ok(Frame::End),
        4 => {}
        _ => return Ok(Frame::Torn),
    }
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 {
        // Some file systems leave zeros at the end after a power cut. Anything
        // else after a zero length is damage.
        let mut rest = [0; 4096];
        loop {
            let n = fill(reader, &mut rest)?;
            if rest[..n].iter().any(|b| *b != 0) {
                return Err(FrameError::Corrupt("the record is empty"));
            }
            if n < rest.len() {
                return Ok(Frame::Torn);
            }
        }
    }
    if length > MAX_RECORD {
        return Err(FrameError::Corrupt("the record length is impossible"));
    }
    let mut payload = vec![0; length];
    let mut hash = [0; 32];
    if fill(reader, &mut payload)? < length || fill(reader, &mut hash)? < 32 {
        return Ok(Frame::Torn);
    }
    Ok(Frame::Record(payload, hash))
}

#[cfg(test)]
mod tests;
