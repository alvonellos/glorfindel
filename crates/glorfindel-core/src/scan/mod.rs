//! The scan itself.
//!
//! One thread owns the databases and hands out work. Worker threads open
//! folders and hash files. Everything a scan must remember is on disk, so
//! stopping it at any moment, even by pulling the plug, loses at most the last
//! half second of work and never a finished record.

mod worker;

use crate::config::Config;
use crate::discover::{self, Places};
use crate::error::{Error, Result};
use crate::ledger::Event;
use crate::meta::{FileMeta, now};
use crate::paths::{decode, encode, tidy};
use crate::priority::{Tier, recency};
use crate::queue::Item;
use crate::store::{Store, random_id};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};
use worker::{Job, Outcome, Prior, Rules};

/// Save progress at least this often.
const SAVE_EVERY: Duration = Duration::from_millis(500);
/// Save progress after this many results.
const SAVE_AFTER: usize = 512;

/// What to scan and how.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Folders or files to scan.
    pub roots: Vec<PathBuf>,
    /// Read every file completely, even if it looks unchanged.
    pub full: bool,
    /// Start over instead of continuing an unfinished scan.
    pub restart: bool,
    /// Stop after this many files. The rest stays queued for next time.
    pub limit: Option<u64>,
}

/// Running totals, also returned at the end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    /// Files read completely.
    pub hashed: u64,
    /// Files that had not changed since last time.
    pub unchanged: u64,
    /// Files that could not be read. They stay unknown.
    pub unreadable: u64,
    /// Files recorded earlier that no longer exist.
    pub gone: u64,
    /// Folders opened.
    pub folders: u64,
    /// Folders that could not be opened. Their contents are unknown.
    pub closed_folders: u64,
    /// Bytes read completely.
    pub bytes: u64,
    /// Whether this continued an unfinished scan.
    pub resumed: bool,
    /// Whether everything in scope was covered.
    pub finished: bool,
    /// The Merkle root, once finished.
    pub merkle_root: Option<String>,
}

impl Progress {
    /// Files dealt with so far.
    pub fn files(&self) -> u64 {
        self.hashed + self.unchanged + self.unreadable
    }
}

/// The folders that make up this whole computer.
pub fn whole_computer() -> Result<Vec<PathBuf>> {
    if cfg!(windows) {
        // Local disks only. Network drives belong to some other computer.
        let disks = sysinfo::Disks::new_with_refreshed_list()
            .map_err(|e| Error::Config(format!("cannot list the disks: {e}")))?;
        Ok(disks.iter().map(|d| d.mount_point().to_owned()).collect())
    } else {
        Ok(vec![PathBuf::from("/")])
    }
}

/// Run a scan, or continue one that was interrupted.
///
/// `stop` can be set from another thread to stop cleanly. `watch` is called
/// with the totals each time progress is saved.
///
/// ```
/// use glorfindel_core::{config::Config, scan, store::Store};
/// use std::sync::atomic::AtomicBool;
/// let (data, files) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
/// std::fs::write(files.path().join("a.txt"), "hello").unwrap();
/// let mut store = Store::open(data.path()).unwrap();
/// let options = scan::Options { roots: vec![files.path().into()], ..Default::default() };
/// let result = scan::run(
///     &mut store, &Config::default(), &options, &AtomicBool::new(false), &mut |_| {},
/// ).unwrap();
/// assert_eq!(result.hashed, 1);
/// assert!(result.finished);
/// ```
pub fn run(
    store: &mut Store,
    config: &Config,
    options: &Options,
    stop: &AtomicBool,
    watch: &mut dyn FnMut(&Progress),
) -> Result<Progress> {
    let roots: Vec<PathBuf> = options
        .roots
        .iter()
        .map(|root| tidy(root).map_err(|e| Error::io(root, e)))
        .collect::<Result<_>>()?;
    let rules = rules(store, config, options);
    let mut progress = Progress::default();
    let scan = begin(store, config, options, &roots, &rules, &mut progress)?;
    let emptied = drain(store, config, options, &rules, stop, watch, &mut progress)?;
    if emptied {
        finish(store, &roots, scan, &mut progress)?;
        watch(&progress);
    }
    Ok(progress)
}

fn tidy_all(folders: &[PathBuf]) -> Vec<PathBuf> {
    // A setting may name a folder that doesn't exist here. That is harmless.
    folders
        .iter()
        .map(|folder| tidy(folder).unwrap_or_else(|_| folder.clone()))
        .collect()
}

/// The folders that a scan never enters, at their true locations.
pub fn excluded(store: &Store, config: &Config) -> Vec<PathBuf> {
    let mut exclude = tidy_all(&config.exclude);
    // Scanning our own ledger would make it change while being read.
    exclude.extend(tidy(store.folder()));
    exclude
}

fn rules(store: &Store, config: &Config, options: &Options) -> Rules {
    Rules {
        hot: tidy_all(&config.hot_folders),
        exclude: excluded(store, config),
        full: options.full,
        rehash_after: i64::from(config.rehash_after_days) * 24 * 60 * 60 * 1000,
    }
}

fn inside(path: &Path, folders: &[PathBuf]) -> bool {
    folders.iter().any(|folder| path.starts_with(folder))
}

/// Start a new scan or pick up the unfinished one, and queue the urgent files.
fn begin(
    store: &mut Store,
    config: &Config,
    options: &Options,
    roots: &[PathBuf],
    rules: &Rules,
    progress: &mut Progress,
) -> Result<String> {
    let encoded: Vec<String> = roots.iter().map(|root| encode(root)).collect();
    // With other exclusions the old queue may hold files that are now off limits,
    // so it is a different scan. Unchanged files are quick to pass again.
    let exclude: Vec<String> = rules.exclude.iter().map(|folder| encode(folder)).collect();
    let scope = serde_json::to_string(&(&encoded, options.full, exclude))?;
    let unfinished = store.queue.unfinished()?;
    let scan = match unfinished {
        Some(old) if old.scope == scope && !options.restart => {
            progress.resumed = true;
            old.scan
        }
        _ => {
            let scan = random_id()?;
            store.record(vec![Event::ScanStarted {
                scan: scan.clone(),
                node: store.node().to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                roots: encoded,
            }])?;
            store.queue.begin(&scan, &scope)?;
            scan
        }
    };
    let mut items = Vec::new();
    if config.discover {
        for (path, tier) in discover::urgent_files(&Places::current()) {
            // Asked to scan one folder, stay in it.
            if inside(&path, roots) && !inside(&path, &rules.exclude) {
                let meta = path.metadata().map(|m| FileMeta::from_metadata(&m));
                let score = meta.map_or(0, |m| recency(&m, now()));
                let hot = inside(&path, &rules.hot);
                items.push(Item {
                    path: encode(&path),
                    folder: false,
                    tier,
                    score,
                    hot,
                });
            }
        }
    }
    let hot_folders = rules
        .hot
        .iter()
        .filter(|hot| inside(hot, roots) && hot.is_dir());
    for folder in hot_folders.chain(roots) {
        if inside(folder, &rules.exclude) {
            continue;
        }
        let hot = inside(folder, &rules.hot);
        let is_folder = folder.is_dir();
        let tier = if is_folder {
            Tier::of_folder(hot)
        } else {
            Tier::of_file(hot, true)
        };
        items.push(Item {
            path: encode(folder),
            folder: is_folder,
            tier,
            score: 0,
            hot,
        });
    }
    store.queue.update(&items, &[])?;
    Ok(scan)
}

/// Results waiting to be saved together.
#[derive(Default)]
struct Unsaved {
    events: Vec<Event>,
    found: Vec<Item>,
    finished: Vec<String>,
}

impl Unsaved {
    fn add(&mut self, path: String, outcome: Outcome, progress: &mut Progress) {
        match outcome {
            Outcome::Folder { items, complete } => {
                progress.folders += 1;
                progress.closed_folders += u64::from(!complete);
                self.found.extend(items);
            }
            Outcome::ClosedFolder => progress.closed_folders += 1,
            Outcome::Unchanged(event) => {
                progress.unchanged += 1;
                self.events.extend(event.map(|event| *event));
            }
            Outcome::Vanished { known } => {
                if known {
                    progress.gone += 1;
                    self.events.push(Event::Gone { path: path.clone() });
                }
            }
            Outcome::Unreadable(event) => {
                progress.unreadable += 1;
                self.events.extend(event.map(|event| *event));
            }
            Outcome::Hashed(event) => {
                progress.hashed += 1;
                if let Event::File { meta, .. } = &*event {
                    progress.bytes += meta.size;
                }
                self.events.push(*event);
            }
        }
        self.finished.push(path);
    }

    fn save(&mut self, store: &mut Store) -> Result<()> {
        // The ledger goes first. See the note in `store`.
        store.record(std::mem::take(&mut self.events))?;
        store.queue.update(&self.found, &self.finished)?;
        self.found.clear();
        self.finished.clear();
        Ok(())
    }
}

/// Work through the queue. Returns whether it was emptied.
fn drain(
    store: &mut Store,
    config: &Config,
    options: &Options,
    rules: &Rules,
    stop: &AtomicBool,
    watch: &mut dyn FnMut(&Progress),
    progress: &mut Progress,
) -> Result<bool> {
    let workers = config.worker_count();
    let (send_job, jobs) = mpsc::channel::<Job>();
    let (send_result, results) = mpsc::channel();
    let jobs = Mutex::new(jobs);
    std::thread::scope(|threads| {
        for _ in 0..workers {
            let send_result = send_result.clone();
            let jobs = &jobs;
            threads.spawn(move || {
                loop {
                    // The lock is released before the work starts.
                    let job = jobs.lock().map(|jobs| jobs.recv());
                    let Ok(Ok(job)) = job else { break };
                    let path = job.item.path.clone();
                    if send_result
                        .send((path, worker::work_safely(job, rules)))
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        drop(send_result);
        // Moved in here so that it is dropped, and the workers end, on any return.
        let send_job = send_job;
        let mut unsaved = Unsaved::default();
        let mut saved = Instant::now();
        let mut save_now = false;
        let mut busy = 0;
        let mut open_folders = 0;
        let mut taken = 0;
        loop {
            let halted = stop.load(Ordering::Relaxed) || options.limit.is_some_and(|l| taken >= l);
            if !halted && busy < workers * 2 {
                // While folders are still being opened, more urgent files may
                // turn up, so nothing less urgent is started.
                let least = if open_folders > 0 {
                    Tier::Folder
                } else {
                    Tier::File
                };
                let allowed = options.limit.map_or(usize::MAX, |l| (l - taken) as usize);
                for item in store.queue.take((workers * 4 - busy).min(allowed), least)? {
                    open_folders += usize::from(item.folder);
                    let prior = store.index.file(&item.path)?.map(Prior::from);
                    taken += u64::from(!item.folder);
                    busy += 1;
                    // The receiver lives as long as this function.
                    let _ = send_job.send(Job { item, prior });
                }
            }
            if busy == 0 {
                unsaved.save(store)?;
                watch(progress);
                // Folders opened last may have added more work.
                if halted {
                    return Ok(store.queue.remaining()? == 0);
                }
                if store.queue.remaining()? == 0 {
                    return Ok(true);
                }
                continue;
            }
            match results.recv_timeout(SAVE_EVERY) {
                Ok((path, outcome)) => {
                    busy -= 1;
                    if matches!(outcome, Outcome::Folder { .. } | Outcome::ClosedFolder) {
                        open_folders -= 1;
                        // Queue what was found before choosing what comes next.
                        save_now = open_folders == 0;
                    }
                    unsaved.add(path, outcome, progress);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::Config("all scanning threads stopped".into()));
                }
            }
            if save_now || unsaved.finished.len() >= SAVE_AFTER || saved.elapsed() >= SAVE_EVERY {
                unsaved.save(store)?;
                saved = Instant::now();
                save_now = false;
                watch(progress);
            }
        }
    })
}

/// Note files that disappeared, then seal the scan with a Merkle root.
fn finish(
    store: &mut Store,
    roots: &[PathBuf],
    scan: String,
    progress: &mut Progress,
) -> Result<()> {
    let mut gone = Vec::new();
    let queue = &store.queue;
    store.index.each_path(|text| {
        let path = decode(&text);
        // Not met in this scan. It may be deleted, or in a folder that could not
        // be opened. Only a clear answer from the disk counts as deleted.
        if inside(&path, roots) && !queue.contains(&text)? && worker::is_gone(&path) {
            gone.push(Event::Gone { path: text });
        }
        Ok(())
    })?;
    progress.gone += gone.len() as u64;
    store.record(gone)?;
    let (files, merkle_root) = store.index.merkle_root()?;
    store.record(vec![Event::ScanFinished {
        scan,
        files,
        merkle_root: merkle_root.clone(),
    }])?;
    store.queue.clear()?;
    progress.finished = true;
    progress.merkle_root = Some(merkle_root);
    Ok(())
}

#[cfg(test)]
mod tests;
