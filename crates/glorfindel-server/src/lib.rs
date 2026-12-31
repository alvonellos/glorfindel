//! [`EngineBackend`]: the real scanner behind the local API.
//!
//! One thread owns the [`Store`] and runs queued scans one at a time. A paused
//! scan keeps that thread, so scans queued behind it wait until it is resumed
//! or cancelled. Searches
//! and lookups use a second, separate connection to the SQLite index, so they
//! answer while a scan is running.
//!
//! The data folder is locked while this runs, so the `glorfindel` command line
//! cannot use the same folder at the same time.
//!
//! ```
//! use glorfindel_api::{Backend, ScanRequest};
//! use glorfindel_core::config::Config;
//! use glorfindel_server::EngineBackend;
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let (data, files) = (tempfile::tempdir()?, tempfile::tempdir()?);
//! let engine = EngineBackend::open(data.path(), Config::default())?;
//! let folder = files.path().to_string_lossy().into_owned();
//! let scan = engine.start_scan(ScanRequest::new([folder])).await?;
//! assert_eq!(scan.id, 1);
//! # Ok(())
//! # }
//! ```
// 2026-12-31 Claude (for alvonellos): adapter between glorfindel-api and glorfindel-core.
use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use glorfindel_api::{
    ApplyRequest, ApplyResult, Backend, BackendError, Event, FileRecord, HashReport, NodeRole,
    NodeStatus, QuarantineItem, Quota, ScanInfo, ScanRequest, ScanState, SearchPage, SearchQuery,
};
use glorfindel_core::{
    config::Config,
    index::Index,
    ledger::Event as Fact,
    paths::{decode, tidy},
    scan,
    store::Store,
};
use tokio::sync::broadcast;

/// Scans waiting or running at once.
pub const MAX_ACTIVE: usize = 32;
/// Finished scans remembered.
pub const MAX_HISTORY: usize = 1024;
/// Furthest a search can page.
pub const MAX_SEARCH_OFFSET: usize = 100_000;

mod files;
mod quarantine;

use quarantine::Quarantine;

struct Job {
    info: ScanInfo,
    /// Tells the running engine to stop, for a pause or a cancel.
    stop: Arc<AtomicBool>,
    paused: bool,
    cancelled: bool,
}

#[derive(Default)]
struct Jobs {
    list: Vec<Job>,
    last_id: u64,
}

struct Shared {
    jobs: Mutex<Jobs>,
    events: broadcast::Sender<Event>,
}

/// Where the outcome of a ledger write is reported.
type Written = mpsc::SyncSender<Result<(), String>>;

/// Work for the scan thread, which alone writes the ledger.
enum Msg {
    Scan(u64),
    Write(Vec<Fact>, Option<Written>),
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Shared {
    /// Changes one scan and tells subscribers.
    fn update(&self, id: u64, change: impl FnOnce(&mut ScanInfo)) -> Option<ScanInfo> {
        let mut jobs = locked(&self.jobs);
        let job = jobs.list.iter_mut().find(|j| j.info.id == id)?;
        change(&mut job.info);
        let scan = job.info.clone();
        // Sent under the lock so events keep the order of the changes.
        let _ = self.events.send(Event::Scan { scan: scan.clone() });
        Some(scan)
    }
}

/// Free VirusTotal allowance. The lookup settings should replace these.
pub const VT_DAILY: u64 = 500;
/// Free VirusTotal per-minute allowance.
pub const VT_PER_MINUTE: u64 = 4;

/// The scan engine as an API [`Backend`].
pub struct EngineBackend {
    shared: Arc<Shared>,
    reader: Arc<Mutex<Index>>,
    node: String,
    quarantine: Arc<Quarantine>,
    queue: Option<mpsc::Sender<Msg>>,
    worker: Option<JoinHandle<()>>,
}

impl EngineBackend {
    /// Opens (or creates) the data folder and starts the scan thread.
    pub fn open(folder: &Path, config: Config) -> glorfindel_core::Result<Self> {
        let store = Store::open(folder)?;
        let reader = Index::open(&folder.join("index.sqlite"))?;
        let node = store.node().to_owned();
        let shared = Arc::new(Shared {
            jobs: Mutex::default(),
            events: broadcast::channel(256).0,
        });
        let quarantine = Arc::new(Quarantine::open(folder)?);
        let (queue, waiting) = mpsc::channel();
        let for_worker = shared.clone();
        let worker = std::thread::spawn(move || work(store, &config, &for_worker, &waiting));
        Ok(Self {
            shared,
            reader: Arc::new(Mutex::new(reader)),
            node,
            quarantine,
            queue: Some(queue),
            worker: Some(worker),
        })
    }

    fn set_paused(&self, id: u64, pause: bool) -> Result<ScanInfo, BackendError> {
        let mut jobs = locked(&self.shared.jobs);
        let job = jobs.list.iter_mut().find(|j| j.info.id == id);
        let job = job.ok_or(BackendError::NotFound)?;
        if job.info.state.is_finished() {
            return Err(BackendError::Conflict("scan already finished".into()));
        }
        if job.paused == pause {
            return Err(BackendError::Conflict(
                "scan is already in that state".into(),
            ));
        }
        job.paused = pause;
        if pause {
            job.stop.store(true, Ordering::Relaxed);
        }
        // A running scan turns `paused` once the engine has stopped.
        job.info.state = match (pause, job.info.state) {
            (true, ScanState::Queued) => ScanState::Paused,
            (false, ScanState::Paused) => ScanState::Queued,
            (_, state) => state,
        };
        let scan = job.info.clone();
        let _ = self.shared.events.send(Event::Scan { scan: scan.clone() });
        Ok(scan)
    }

    fn writer(&self) -> Result<mpsc::Sender<Msg>, BackendError> {
        self.queue
            .clone()
            .ok_or_else(|| BackendError::Internal("the scan thread has stopped".into()))
    }

    /// Runs quarantine work, which touches the disk, off the async threads.
    async fn in_quarantine<T: Send + 'static>(
        &self,
        task: impl FnOnce(&Quarantine) -> Result<T, BackendError> + Send + 'static,
    ) -> Result<T, BackendError> {
        let quarantine = self.quarantine.clone();
        tokio::task::spawn_blocking(move || task(&quarantine))
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    /// Runs an index query off the async threads.
    async fn read<T: Send + 'static>(
        &self,
        query: impl FnOnce(&Index) -> glorfindel_core::Result<T> + Send + 'static,
    ) -> Result<T, BackendError> {
        let reader = self.reader.clone();
        tokio::task::spawn_blocking(move || query(&locked(&reader)))
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?
            .map_err(|e| BackendError::Internal(e.to_string()))
    }
}

impl Drop for EngineBackend {
    /// Stops any running scan and releases the data folder.
    fn drop(&mut self) {
        for job in &mut locked(&self.shared.jobs).list {
            job.cancelled = true;
            job.stop.store(true, Ordering::Relaxed);
        }
        self.queue = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// What the scan thread should do with the scan it holds.
enum Next {
    /// Run it (or continue it).
    Run(Vec<String>, Arc<AtomicBool>),
    /// Paused: hold on to it.
    Wait,
    /// Finished, cancelled or forgotten.
    Drop,
}

fn next(shared: &Shared, id: u64) -> Next {
    let jobs = locked(&shared.jobs);
    match jobs.list.iter().find(|j| j.info.id == id) {
        Some(job) if job.cancelled || job.info.state.is_finished() => Next::Drop,
        Some(job) if job.paused => Next::Wait,
        Some(job) => {
            job.stop.store(false, Ordering::Relaxed);
            Next::Run(job.info.paths.clone(), job.stop.clone())
        }
        None => Next::Drop,
    }
}

fn write(store: &mut Store, facts: Vec<Fact>, reply: Option<Written>) {
    let result = store.record(facts).map_err(|e| e.to_string());
    if let Err(e) = &result {
        eprintln!("glorfindel-server: could not write the ledger: {e}");
    }
    if let Some(reply) = reply {
        // The caller may have given up waiting.
        let _ = reply.send(result);
    }
}

fn work(mut store: Store, config: &Config, shared: &Shared, inbox: &mpsc::Receiver<Msg>) {
    // Scans that arrived while another one was held.
    let mut later = VecDeque::new();
    loop {
        if let Some(id) = later.pop_front() {
            hold(&mut store, config, shared, id, inbox, &mut later);
            continue;
        }
        match inbox.recv() {
            Ok(Msg::Scan(id)) => later.push_back(id),
            Ok(Msg::Write(facts, reply)) => write(&mut store, facts, reply),
            Err(mpsc::RecvError) => break,
        }
    }
}

/// Files under the scanned folders that a source already calls bad.
fn detected_under(store: &Store, roots: &[String]) -> glorfindel_core::Result<Vec<FileRecord>> {
    let roots: Vec<PathBuf> = roots
        .iter()
        .map(|r| tidy(Path::new(r)).unwrap_or_else(|_| PathBuf::from(r)))
        .collect();
    // No limit here: it would apply before the folder is considered, and drop
    // files in this scan in favour of others elsewhere.
    let mut found = store.index.detections(i64::MAX as usize)?;
    found.retain(|f| {
        let path = decode(&f.path);
        roots.iter().any(|root| path.starts_with(root))
    });
    files::wire_all(&store.index, store.node(), found)
}

/// Keeps one scan until it ends, across any number of pauses.
fn hold(
    store: &mut Store,
    config: &Config,
    shared: &Shared,
    id: u64,
    inbox: &mpsc::Receiver<Msg>,
    later: &mut VecDeque<u64>,
) {
    // Totals from the runs before the latest pause.
    let (mut seen, mut hashed) = (0, 0);
    loop {
        let (paths, stop) = match next(shared, id) {
            Next::Run(paths, stop) => (paths, stop),
            Next::Wait => {
                match inbox.recv_timeout(Duration::from_millis(20)) {
                    Ok(Msg::Scan(other)) => later.push_back(other),
                    Ok(Msg::Write(facts, reply)) => write(store, facts, reply),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    // Shutting down: the scan stays queued on disk.
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
                continue;
            }
            Next::Drop => return,
        };
        shared.update(id, |s| s.state = ScanState::Running);
        let options = scan::Options {
            roots: paths.iter().map(PathBuf::from).collect(),
            ..scan::Options::default()
        };
        let mut last = (0, 0);
        let result = scan::run(store, config, &options, &stop, &mut |p| {
            last = (p.files(), p.hashed);
            shared.update(id, |s| {
                s.files_seen = seen + p.files();
                s.files_hashed = hashed + p.hashed;
            });
        });
        seen += last.0;
        hashed += last.1;
        let detected = detected_under(store, &paths).unwrap_or_else(|e| {
            eprintln!("glorfindel-server: could not list detections: {e}");
            Vec::new()
        });
        let mut jobs = locked(&shared.jobs);
        let Some(job) = jobs.list.iter_mut().find(|j| j.info.id == id) else {
            return;
        };
        job.info.state = match result {
            Ok(p) if p.finished => ScanState::Completed,
            Ok(_) if job.cancelled => ScanState::Cancelled,
            Ok(_) if job.paused => ScanState::Paused,
            // Resumed before the engine had even stopped.
            Ok(_) => ScanState::Queued,
            Err(e) => {
                eprintln!("glorfindel-server: scan {id} failed: {e}");
                ScanState::Failed
            }
        };
        if job.info.state.is_finished() {
            job.info.finished_at = Some(now());
            job.info.flagged = (!detected.is_empty()).then_some(detected.len() as u64);
            for file in detected {
                let _ = shared.events.send(Event::Detection { scan_id: id, file });
            }
        }
        let _ = shared.events.send(Event::Scan {
            scan: job.info.clone(),
        });
    }
}

#[async_trait]
impl Backend for EngineBackend {
    async fn start_scan(&self, request: ScanRequest) -> Result<ScanInfo, BackendError> {
        for path in &request.paths {
            let path = Path::new(path);
            // Relative paths would depend on where the server was started.
            if !path.is_absolute() || !path.exists() {
                return Err(BackendError::Invalid(
                    "each path must be absolute and exist".into(),
                ));
            }
        }
        let mut jobs = locked(&self.shared.jobs);
        let active = jobs.list.iter().filter(|j| !j.info.state.is_finished());
        if active.count() >= MAX_ACTIVE {
            return Err(BackendError::Unavailable("too many scans waiting".into()));
        }
        if jobs.list.len() >= MAX_HISTORY
            && let Some(old) = jobs.list.iter().position(|j| j.info.state.is_finished())
        {
            jobs.list.remove(old);
        }
        jobs.last_id += 1;
        let scan = ScanInfo {
            id: jobs.last_id,
            state: ScanState::Queued,
            paths: request.paths,
            files_seen: 0,
            files_hashed: 0,
            flagged: None,
            started_at: now(),
            finished_at: None,
        };
        jobs.list.push(Job {
            info: scan.clone(),
            stop: Arc::default(),
            paused: false,
            cancelled: false,
        });
        let _ = self.shared.events.send(Event::Scan { scan: scan.clone() });
        self.queue
            .as_ref()
            .and_then(|q| q.send(Msg::Scan(scan.id)).ok())
            .ok_or_else(|| BackendError::Internal("the scan thread has stopped".into()))?;
        Ok(scan)
    }

    async fn list_scans(&self) -> Result<Vec<ScanInfo>, BackendError> {
        let jobs = locked(&self.shared.jobs);
        Ok(jobs.list.iter().map(|j| j.info.clone()).collect())
    }

    async fn get_scan(&self, id: u64) -> Result<ScanInfo, BackendError> {
        let jobs = locked(&self.shared.jobs);
        let job = jobs.list.iter().find(|j| j.info.id == id);
        job.map(|j| j.info.clone()).ok_or(BackendError::NotFound)
    }

    /// A queued scan is cancelled at once. A running one is asked to stop and
    /// turns `cancelled` shortly after.
    async fn cancel_scan(&self, id: u64) -> Result<ScanInfo, BackendError> {
        let mut jobs = locked(&self.shared.jobs);
        let job = jobs.list.iter_mut().find(|j| j.info.id == id);
        let job = job.ok_or(BackendError::NotFound)?;
        if job.info.state.is_finished() {
            return Err(BackendError::Conflict("scan already finished".into()));
        }
        job.cancelled = true;
        job.stop.store(true, Ordering::Relaxed);
        if matches!(job.info.state, ScanState::Queued | ScanState::Paused) {
            job.info.state = ScanState::Cancelled;
            job.info.finished_at = Some(now());
            let _ = self.shared.events.send(Event::Scan {
                scan: job.info.clone(),
            });
        }
        Ok(job.info.clone())
    }

    async fn search(&self, query: SearchQuery) -> Result<SearchPage, BackendError> {
        let start: usize = match &query.cursor {
            Some(c) => c
                .parse()
                .ok()
                .filter(|n| *n <= MAX_SEARCH_OFFSET)
                .ok_or_else(|| BackendError::Invalid("bad cursor".into()))?,
            None => 0,
        };
        let limit = query.page_size() as usize;
        let node = self.node.clone();
        self.read(move |index| {
            // One extra row shows whether there is another page.
            let mut found = index.search(&query.q, start + limit + 1)?;
            let more = found.len() > start + limit;
            found.truncate(start + limit);
            let found = found.split_off(start.min(found.len()));
            Ok(SearchPage {
                items: files::wire_all(index, &node, found)?,
                next_cursor: more.then(|| (start + limit).to_string()),
            })
        })
        .await
    }

    async fn lookup_hash(&self, hash: String) -> Result<HashReport, BackendError> {
        let node = self.node.clone();
        self.read(move |index| {
            let records = index.by_hash(&hash)?;
            let mut shas: BTreeSet<String> = records
                .iter()
                .filter_map(|r| r.content.as_ref())
                .map(|c| c.digests.sha256.clone())
                .collect();
            // A source may know a hash that no file here has.
            if hash.len() == 64 {
                shas.insert(hash.clone());
            }
            let mut found = Vec::new();
            for sha256 in &shas {
                found.extend(index.opinions(sha256)?.into_iter().map(|o| o.state));
            }
            Ok(HashReport {
                verdict: files::verdict(found, !records.is_empty()),
                files: files::wire_all(index, &node, records)?,
                hash,
            })
        })
        .await
    }

    /// Only this computer until the network crate reports the others.
    async fn nodes(&self) -> Result<Vec<NodeStatus>, BackendError> {
        Ok(vec![NodeStatus {
            id: self.node.clone(),
            name: sysinfo::System::host_name().unwrap_or_else(|_| "this computer".into()),
            role: NodeRole::Leader,
            online: true,
            uptime_secs: sysinfo::System::uptime().unwrap_or(0),
        }])
    }

    async fn pause_scan(&self, id: u64) -> Result<ScanInfo, BackendError> {
        self.set_paused(id, true)
    }

    async fn resume_scan(&self, id: u64) -> Result<ScanInfo, BackendError> {
        self.set_paused(id, false)
    }

    async fn detections(&self, limit: u32) -> Result<Vec<FileRecord>, BackendError> {
        let node = self.node.clone();
        self.read(move |index| files::wire_all(index, &node, index.detections(limit as usize)?))
            .await
    }

    async fn quarantine_items(&self) -> Result<Vec<QuarantineItem>, BackendError> {
        // Bring newly detected files into the list first.
        let found = self
            .read(|index| files::findings(index, index.detections(quarantine::MAX_FLAGGED)?))
            .await?;
        let ledger = self.writer()?;
        self.in_quarantine(move |q| q.list(&found, &ledger)).await
    }

    async fn tick_item(&self, id: i64, on: bool) -> Result<QuarantineItem, BackendError> {
        self.in_quarantine(move |q| q.tick(id, on)).await
    }

    /// Refused while a scan is running: every step must reach the ledger
    /// before a file moves, and the running scan holds it. Pause first.
    async fn apply(&self, request: ApplyRequest) -> Result<Vec<ApplyResult>, BackendError> {
        // Checked here too, so no caller of the library can skip it.
        request.validate().map_err(BackendError::Invalid)?;
        let running = locked(&self.shared.jobs)
            .list
            .iter()
            .any(|j| j.info.state == ScanState::Running);
        if running {
            return Err(BackendError::Conflict(
                "pause or finish the running scan first".into(),
            ));
        }
        let ledger = self.writer()?;
        self.in_quarantine(move |q| q.apply(&request, &ledger))
            .await
    }

    async fn checklist(&self) -> Result<Vec<String>, BackendError> {
        self.in_quarantine(|q| q.checklist()).await
    }

    async fn tick_checklist(&self, id: String, on: bool) -> Result<Vec<String>, BackendError> {
        self.in_quarantine(move |q| q.tick_checklist(&id, on)).await
    }

    async fn quotas(&self) -> Result<Vec<Quota>, BackendError> {
        let millis = i64::try_from(now()).unwrap_or(0) * 1000;
        let midnight = millis - millis % 86_400_000;
        self.read(move |index| {
            Ok(vec![Quota {
                source: "virustotal".into(),
                used_today: index.requests_since("virustotal", midnight)?,
                used_last_minute: index.requests_since("virustotal", millis - 60_000)?,
                daily_limit: Some(VT_DAILY),
                per_minute_limit: Some(VT_PER_MINUTE),
            }])
        })
        .await
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.shared.events.subscribe()
    }
}
