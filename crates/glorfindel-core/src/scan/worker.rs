//! What the worker threads do: open one folder or hash one file.

use crate::filetype::runs_by_name;
use crate::hashing::{fast::fast_hash, hash_reader};
use crate::index::FileRecord;
use crate::ledger::{Event, SkipReason};
use crate::meta::{FileMeta, Millis, cloud_only, executable_bit, now, open_regular};
use crate::paths::{decode, encode};
use crate::priority::{Tier, recency};
use crate::queue::Item;
use std::fs;
use std::io::{self, ErrorKind, Seek};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};

/// Settings the workers need, with all paths tidied.
pub struct Rules {
    /// Important folders.
    pub hot: Vec<PathBuf>,
    /// Folders to stay out of.
    pub exclude: Vec<PathBuf>,
    /// Read everything completely.
    pub full: bool,
    /// Read completely again after this long.
    pub rehash_after: Millis,
}

/// What the index already knew about a file.
#[derive(Default)]
pub struct Prior {
    pub meta: Option<FileMeta>,
    pub fast: Option<String>,
    pub problem: Option<SkipReason>,
    pub tier: Option<Tier>,
    pub recorded: Millis,
}

impl From<FileRecord> for Prior {
    fn from(record: FileRecord) -> Self {
        Self {
            meta: record.meta,
            fast: record.content.map(|c| c.fast),
            problem: record.problem,
            tier: record.tier,
            recorded: record.recorded,
        }
    }
}

/// One piece of work.
pub struct Job {
    pub item: Item,
    pub prior: Option<Prior>,
}

/// What came of it.
#[derive(Debug)]
pub enum Outcome {
    /// A folder's contents, ready for the queue. `complete` is false if the
    /// system failed to list some of them.
    Folder { items: Vec<Item>, complete: bool },
    /// A folder that could not be opened.
    ClosedFolder,
    /// The file is as it was.
    Unchanged(Option<Box<Event>>),
    /// The file no longer exists. `known` says whether it was ever recorded.
    Vanished { known: bool },
    /// The file could not be hashed. The event is left out if nothing is new.
    Unreadable(Option<Box<Event>>),
    /// The file was read completely.
    Hashed(Box<Event>),
}

/// Do one job, and survive a fault in our own code while doing it.
///
/// NOTE(2026-12-31, Claude): files can be crafted to upset whatever reads them.
/// A panic used to end the thread without an answer, and the scan then waited
/// for that answer forever.
pub fn work_safely(job: Job, rules: &Rules) -> Outcome {
    let (folder, path) = (job.item.folder, job.item.path.clone());
    let known = job.prior.as_ref().and_then(|p| p.problem.clone());
    std::panic::catch_unwind(AssertUnwindSafe(|| work(job, rules))).unwrap_or_else(|_| {
        if folder {
            return Outcome::ClosedFolder;
        }
        let reason = SkipReason::Unreadable("the scanner failed on this file".into());
        let news = known.as_ref() != Some(&reason);
        Outcome::Unreadable(news.then(|| Box::new(Event::Skipped { path, reason })))
    })
}

/// Do one job.
fn work(job: Job, rules: &Rules) -> Outcome {
    let path = decode(&job.item.path);
    #[cfg(test)]
    assert!(!path.ends_with("upsets-the-scanner"), "as a test asked");
    if job.item.folder {
        open_folder(&path, job.item.hot, rules)
    } else {
        hash_file(&path, job, rules)
    }
}

fn open_folder(folder: &Path, hot: bool, rules: &Rules) -> Outcome {
    let Ok(entries) = fs::read_dir(folder) else {
        return Outcome::ClosedFolder;
    };
    let now = now();
    let mut items = Vec::new();
    let mut complete = true;
    for entry in entries {
        let Ok(entry) = entry else {
            complete = false;
            continue;
        };
        let path = entry.path();
        if rules.exclude.contains(&path) {
            continue;
        }
        // This does not follow links. A link's target is scanned where it
        // really is, and links that form a circle can't trap the scan.
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            // Queued as a file, so that reading it records the reason.
            Err(_) => {
                items.push(Item {
                    path: encode(&path),
                    folder: false,
                    tier: Tier::of_file(hot, runs_by_name(&path)),
                    score: 0,
                    hot,
                });
                continue;
            }
        };
        let hot = hot || rules.hot.contains(&path);
        let (tier, score) = if meta.is_dir() {
            (Tier::of_folder(hot), 0)
        } else if meta.is_file() {
            // Only an exact marker is passed over. See the note in `marker`.
            if crate::marker::is_marker(&path) {
                continue;
            }
            let program = runs_by_name(&path) || executable_bit(&meta);
            let score = recency(&FileMeta::from_metadata(&meta), now);
            (Tier::of_file(hot, program), score)
        } else {
            // Links, pipes, sockets and devices hold no contents of their own.
            continue;
        };
        let folder = meta.is_dir();
        items.push(Item {
            path: encode(&path),
            folder,
            tier,
            score,
            hot,
        });
    }
    Outcome::Folder { items, complete }
}

fn hash_file(path: &Path, job: Job, rules: &Rules) -> Outcome {
    let known = job.prior.is_some();
    let prior = job.prior.unwrap_or_default();
    let skipped = |reason: SkipReason| {
        let event = Event::Skipped {
            path: job.item.path.clone(),
            reason: reason.clone(),
        };
        Outcome::Unreadable((prior.problem.as_ref() != Some(&reason)).then(|| Box::new(event)))
    };
    match read(path, &prior, rules) {
        Ok(Read::Unchanged) => {
            // A program can start running without changing. Lookups go in the
            // stored order, so the new urgency has to be stored as well.
            let moved = prior.tier != Some(job.item.tier);
            Outcome::Unchanged(moved.then(|| {
                Box::new(Event::Priority {
                    path: job.item.path.clone(),
                    tier: job.item.tier,
                })
            }))
        }
        Ok(Read::Skip(reason)) => skipped(reason),
        Ok(Read::Done {
            meta,
            fast,
            contents,
        }) => Outcome::Hashed(Box::new(Event::File {
            path: job.item.path.clone(),
            meta: *meta,
            fast,
            digests: contents.digests,
            mime: contents.mime,
            tier: job.item.tier,
            secret: contents.secret,
        })),
        Err(e) if e.kind() == ErrorKind::NotFound => Outcome::Vanished { known },
        Err(e) => skipped(SkipReason::Unreadable(e.to_string())),
    }
}

enum Read {
    Unchanged,
    Skip(SkipReason),
    Done {
        meta: Box<FileMeta>,
        fast: String,
        contents: Box<crate::hashing::Contents>,
    },
}

fn read(path: &Path, prior: &Prior, rules: &Rules) -> io::Result<Read> {
    if cloud_only(&fs::symlink_metadata(path)?) {
        return Ok(Read::Skip(SkipReason::CloudOnly));
    }
    let mut file = open_regular(path)?;
    let before = FileMeta::from_file(&file)?;
    let fast = match fast_hash(&mut file, before.size) {
        // Shorter than a moment ago.
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
            return Ok(Read::Skip(SkipReason::ChangedWhileReading));
        }
        fast => fast?,
    };
    // Dates can be set back to hide a change, so the fast hash is compared too,
    // and after a while the file is read completely in any case.
    let looks_same = prior.fast.as_ref() == Some(&fast)
        && prior
            .meta
            .as_ref()
            .is_some_and(|m| m.same_contents_likely(&before));
    if looks_same && !rules.full && now() - prior.recorded < rules.rehash_after {
        return Ok(Read::Unchanged);
    }
    file.rewind()?;
    let contents = hash_reader(&file)?;
    let mut after = FileMeta::from_file(&file)?;
    if cfg!(windows) {
        // Being read can itself move the change time there. The earlier one is
        // stored, so if this was a real change, the next scan reads it again.
        after.changed = before.changed;
    }
    if contents.size != before.size || !before.same_contents_likely(&after) {
        return Ok(Read::Skip(SkipReason::ChangedWhileReading));
    }
    Ok(Read::Done {
        meta: Box::new(before),
        fast,
        contents: Box::new(contents),
    })
}

/// Whether a path clearly holds no regular file any more.
pub fn is_gone(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.is_file(),
        Err(e) => matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}
