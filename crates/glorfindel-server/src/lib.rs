//! [`EngineBackend`]: the real scanner behind the local API.
//!
//! One thread owns the [`Store`] and runs queued scans one at a time. Searches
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
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use glorfindel_api::{
    Backend, BackendError, Event, FileRecord, HashReport, NodeRole, NodeStatus, Quota, ScanInfo,
    ScanRequest, ScanState, SearchPage, SearchQuery, SourceOpinion, Verdict,
};
use glorfindel_core::{
    config::Config,
    index::{FileRecord as Record, Index},
    paths::decode,
    scan,
    store::Store,
    verdict::{State, worst},
};
use tokio::sync::broadcast;

/// Scans waiting or running at once.
pub const MAX_ACTIVE: usize = 32;
/// Finished scans remembered.
pub const MAX_HISTORY: usize = 1024;
/// Furthest a search can page.
pub const MAX_SEARCH_OFFSET: usize = 100_000;

struct Job {
    info: ScanInfo,
    stop: Arc<AtomicBool>,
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
    queue: Option<mpsc::Sender<u64>>,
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
        let (queue, waiting) = mpsc::channel();
        let for_worker = shared.clone();
        let worker = std::thread::spawn(move || work(store, &config, &for_worker, &waiting));
        Ok(Self {
            shared,
            reader: Arc::new(Mutex::new(reader)),
            node,
            queue: Some(queue),
            worker: Some(worker),
        })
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
        for job in &locked(&self.shared.jobs).list {
            job.stop.store(true, Ordering::Relaxed);
        }
        self.queue = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn work(mut store: Store, config: &Config, shared: &Shared, waiting: &mpsc::Receiver<u64>) {
    for id in waiting {
        let next = {
            let jobs = locked(&shared.jobs);
            jobs.list
                .iter()
                .find(|j| j.info.id == id && j.info.state == ScanState::Queued)
                .map(|j| (j.info.paths.clone(), j.stop.clone()))
        };
        // Cancelled while queued, or the server is shutting down.
        let Some((paths, stop)) = next else { continue };
        if stop.load(Ordering::Relaxed) {
            continue;
        }
        shared.update(id, |s| s.state = ScanState::Running);
        let options = scan::Options {
            roots: paths.iter().map(PathBuf::from).collect(),
            ..scan::Options::default()
        };
        let result = scan::run(&mut store, config, &options, &stop, &mut |p| {
            shared.update(id, |s| {
                s.files_seen = p.files();
                s.files_hashed = p.hashed;
            });
        });
        let state = match result {
            Ok(p) if p.finished => ScanState::Completed,
            Ok(_) => ScanState::Cancelled,
            Err(e) => {
                eprintln!("glorfindel-server: scan {id} failed: {e}");
                ScanState::Failed
            }
        };
        shared.update(id, |s| {
            s.state = state;
            s.finished_at = Some(now());
        });
    }
}

/// How the engine's opinions read on the wire. No opinion ever becomes "good".
fn verdict(states: impl IntoIterator<Item = State>, on_record: bool) -> Verdict {
    match worst(states) {
        Some(State::Malicious) => Verdict::KnownBad,
        Some(State::Suspicious) => Verdict::Suspicious,
        Some(State::Known) => Verdict::KnownSoftware,
        Some(State::NoDetections) => Verdict::NoDetections,
        Some(State::NotFound) | None if on_record => Verdict::SeenBefore,
        Some(State::NotFound) | None => Verdict::Unknown,
    }
}

fn states(index: &Index, sha256: &str) -> glorfindel_core::Result<Vec<State>> {
    Ok(index
        .opinions(sha256)?
        .into_iter()
        .map(|o| o.state)
        .collect())
}

fn wire(index: &Index, node: &str, record: Record) -> glorfindel_core::Result<FileRecord> {
    let path = decode(&record.path).to_string_lossy().into_owned();
    let Some(content) = record.content else {
        return Ok(FileRecord {
            path,
            sha256: None,
            sha1: None,
            md5: None,
            ssdeep: None,
            mime: None,
            verdict: Verdict::Unknown,
            sources: Vec::new(),
            node: node.to_owned(),
        });
    };
    let opinions = index.opinions(&content.digests.sha256)?;
    let sources = opinions
        .iter()
        .map(|o| SourceOpinion {
            source: o.source.clone(),
            verdict: verdict([o.state], true),
            detail: o.detail.clone(),
        })
        .collect();
    let verdict = verdict(opinions.iter().map(|o| o.state), true);
    let digests = content.digests;
    Ok(FileRecord {
        path,
        sha256: Some(digests.sha256),
        sha1: Some(digests.sha1),
        md5: Some(digests.md5),
        ssdeep: digests.ssdeep,
        mime: Some(content.mime),
        verdict,
        sources,
        node: node.to_owned(),
    })
}

fn wire_all(
    index: &Index,
    node: &str,
    records: Vec<Record>,
) -> glorfindel_core::Result<Vec<FileRecord>> {
    records.into_iter().map(|r| wire(index, node, r)).collect()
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
            flagged: 0,
            started_at: now(),
            finished_at: None,
        };
        jobs.list.push(Job {
            info: scan.clone(),
            stop: Arc::default(),
        });
        let _ = self.shared.events.send(Event::Scan { scan: scan.clone() });
        self.queue
            .as_ref()
            .and_then(|q| q.send(scan.id).ok())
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
        job.stop.store(true, Ordering::Relaxed);
        if job.info.state == ScanState::Queued {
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
                items: wire_all(index, &node, found)?,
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
                found.extend(states(index, sha256)?);
            }
            Ok(HashReport {
                verdict: verdict(found, !records.is_empty()),
                files: wire_all(index, &node, records)?,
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

    /// The index cannot list files by verdict yet, so this says so rather
    /// than answering with an empty list that would read as "nothing found".
    async fn detections(&self, _limit: u32) -> Result<Vec<FileRecord>, BackendError> {
        Err(BackendError::Unavailable(
            "listing detections is not supported yet".into(),
        ))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_opinion_ever_reads_as_safe() {
        use State::*;
        let cases = [
            (vec![], false, Verdict::Unknown),
            (vec![], true, Verdict::SeenBefore),
            (vec![NotFound], false, Verdict::Unknown),
            (vec![NotFound], true, Verdict::SeenBefore),
            (vec![Known], true, Verdict::KnownSoftware),
            (vec![NoDetections], true, Verdict::NoDetections),
            (vec![Known, Suspicious], true, Verdict::Suspicious),
            (vec![Known, Malicious], false, Verdict::KnownBad),
        ];
        for (states, on_record, expected) in cases {
            let got = verdict(states.clone(), on_record);
            assert_eq!(got, expected, "{states:?} {on_record}");
            assert!(!got.is_safe());
        }
    }
}
