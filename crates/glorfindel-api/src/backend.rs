//! The seam between the API and the scan engine.
// 2026-12-31 Claude: the engine implements `Backend`; the servers only see this.
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::{
    ApplyRequest, ApplyResult, BackendError, Event, FileRecord, HashReport, NodeRole, NodeStatus,
    QuarantineItem, Quota, ScanInfo, ScanRequest, ScanState, SearchPage, SearchQuery, Verdict,
};

/// Result of a backend call.
pub type Result<T> = std::result::Result<T, BackendError>;

/// What the API needs from the scanner. Inputs are already validated, and
/// hashes are lowercase hex. Methods must return quickly: a scan runs in the
/// background and reports through [`Backend::subscribe`].
#[async_trait]
pub trait Backend: Send + Sync + 'static {
    /// Queue a scan.
    async fn start_scan(&self, request: ScanRequest) -> Result<ScanInfo>;
    /// All scans, oldest first.
    async fn list_scans(&self) -> Result<Vec<ScanInfo>>;
    /// One scan.
    async fn get_scan(&self, id: u64) -> Result<ScanInfo>;
    /// Stop a scan; a finished scan is a [`BackendError::Conflict`].
    async fn cancel_scan(&self, id: u64) -> Result<ScanInfo>;
    /// Search file records.
    async fn search(&self, query: SearchQuery) -> Result<SearchPage>;
    /// What is known about a hash. Never sends file contents anywhere.
    async fn lookup_hash(&self, hash: String) -> Result<HashReport>;
    /// Status of each computer.
    async fn nodes(&self) -> Result<Vec<NodeStatus>>;
    /// Hold a queued or running scan until [`Backend::resume_scan`].
    async fn pause_scan(&self, _id: u64) -> Result<ScanInfo> {
        Err(unsupported())
    }
    /// Continue a paused scan.
    async fn resume_scan(&self, _id: u64) -> Result<ScanInfo> {
        Err(unsupported())
    }
    /// Files flagged for a person to decide on, and earlier decisions.
    async fn quarantine_items(&self) -> Result<Vec<QuarantineItem>> {
        Err(unsupported())
    }
    /// Tick or untick one item. Moves nothing.
    async fn tick_item(&self, _id: i64, _on: bool) -> Result<QuarantineItem> {
        Err(unsupported())
    }
    /// Act on confirmed items. The request is already validated.
    async fn apply(&self, _request: ApplyRequest) -> Result<Vec<ApplyResult>> {
        Err(unsupported())
    }
    /// Ticked entries of the after-scan checklist.
    async fn checklist(&self) -> Result<Vec<String>> {
        Err(unsupported())
    }
    /// Tick or untick a checklist entry.
    async fn tick_checklist(&self, _id: String, _on: bool) -> Result<Vec<String>> {
        Err(unsupported())
    }
    /// Files with a bad or suspicious verdict, at most `limit`.
    async fn detections(&self, limit: u32) -> Result<Vec<FileRecord>>;
    /// Request allowance per outside source.
    async fn quotas(&self) -> Result<Vec<Quota>>;
    /// Live events from now on.
    fn subscribe(&self) -> broadcast::Receiver<Event>;
}

fn unsupported() -> BackendError {
    BackendError::Unavailable("not supported here".into())
}

#[derive(Default)]
struct State {
    checklist: std::collections::BTreeSet<String>,
    scans: Vec<ScanInfo>,
    files: Vec<FileRecord>,
    nodes: Vec<NodeStatus>,
    quotas: Vec<Quota>,
    last_id: u64,
}

/// An in-memory [`Backend`]. It does not read the disk; tests and interface
/// developers push files and progress into it.
///
/// ```
/// use glorfindel_api::{Backend, MemoryBackend, ScanRequest, ScanState};
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let backend = MemoryBackend::new();
/// let scan = backend.start_scan(ScanRequest::new(["/tmp"])).await.unwrap();
/// backend.finish(scan.id).unwrap();
/// assert_eq!(backend.get_scan(scan.id).await.unwrap().state, ScanState::Completed);
/// # }
/// ```
pub struct MemoryBackend {
    state: Mutex<State>,
    events: broadcast::Sender<Event>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryBackend {
    /// Scans remembered; beyond this the oldest finished one is dropped.
    pub const MAX_SCANS: usize = 1024;

    /// An empty backend with this computer as leader.
    pub fn new() -> Self {
        let nodes = vec![NodeStatus {
            id: "local".into(),
            name: "this computer".into(),
            role: NodeRole::Leader,
            online: true,
            uptime_secs: 0,
        }];
        Self {
            state: Mutex::new(State {
                nodes,
                ..State::default()
            }),
            events: broadcast::channel(256).0,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn emit(&self, event: Event) {
        // No listeners is fine.
        let _ = self.events.send(event);
    }

    /// Record a file found by a scan, updating counters and sending events.
    pub fn add_file(&self, scan_id: u64, file: FileRecord) -> Result<()> {
        let flagged = matches!(file.verdict, Verdict::KnownBad | Verdict::Suspicious);
        let scan = {
            let mut s = self.lock();
            let scan = running(&mut s.scans, scan_id)?;
            if scan.state == ScanState::Paused {
                return Err(BackendError::Conflict("scan is paused".into()));
            }
            scan.state = ScanState::Running;
            scan.files_seen += 1;
            scan.files_hashed += 1;
            if flagged {
                scan.flagged = Some(scan.flagged.unwrap_or(0) + 1);
            }
            let scan = scan.clone();
            s.files.push(file.clone());
            scan
        };
        if flagged {
            self.emit(Event::Detection { scan_id, file });
        }
        self.emit(Event::Scan { scan });
        Ok(())
    }

    /// Set what [`Backend::quotas`] reports.
    pub fn set_quotas(&self, quotas: Vec<Quota>) {
        self.lock().quotas = quotas;
    }

    /// Mark a scan completed.
    pub fn finish(&self, scan_id: u64) -> Result<()> {
        self.end(scan_id, ScanState::Completed).map(drop)
    }

    /// Add or replace a computer by id.
    pub fn set_node(&self, node: NodeStatus) {
        {
            let mut s = self.lock();
            match s.nodes.iter_mut().find(|n| n.id == node.id) {
                Some(n) => *n = node.clone(),
                None => s.nodes.push(node.clone()),
            }
        }
        self.emit(Event::Node { node });
    }

    fn hold(&self, id: u64, pause: bool) -> Result<ScanInfo> {
        let scan = {
            let mut s = self.lock();
            let scan = running(&mut s.scans, id)?;
            if pause == (scan.state == ScanState::Paused) {
                return Err(BackendError::Conflict(
                    "scan is already in that state".into(),
                ));
            }
            scan.state = match (pause, scan.files_seen) {
                (true, _) => ScanState::Paused,
                (false, 0) => ScanState::Queued,
                (false, _) => ScanState::Running,
            };
            scan.clone()
        };
        self.emit(Event::Scan { scan: scan.clone() });
        Ok(scan)
    }

    fn end(&self, id: u64, state: ScanState) -> Result<ScanInfo> {
        let scan = {
            let mut s = self.lock();
            let scan = running(&mut s.scans, id)?;
            scan.state = state;
            scan.finished_at = Some(now());
            scan.clone()
        };
        self.emit(Event::Scan { scan: scan.clone() });
        Ok(scan)
    }
}

fn running(scans: &mut [ScanInfo], id: u64) -> Result<&mut ScanInfo> {
    let scan = scans
        .iter_mut()
        .find(|s| s.id == id)
        .ok_or(BackendError::NotFound)?;
    if scan.state.is_finished() {
        return Err(BackendError::Conflict("scan already finished".into()));
    }
    Ok(scan)
}

fn has_hash(f: &FileRecord, hash: &str) -> bool {
    f.sha256.as_deref() == Some(hash)
        || f.sha1.as_deref() == Some(hash)
        || f.md5.as_deref() == Some(hash)
}

#[async_trait]
impl Backend for MemoryBackend {
    async fn start_scan(&self, request: ScanRequest) -> Result<ScanInfo> {
        let scan = {
            let mut s = self.lock();
            if s.scans.len() >= Self::MAX_SCANS {
                // Forget the oldest finished scan; unfinished ones are kept.
                let old = s.scans.iter().position(|x| x.state.is_finished());
                let old = old.ok_or_else(|| BackendError::Unavailable("too many scans".into()))?;
                s.scans.remove(old);
            }
            s.last_id += 1;
            let scan = ScanInfo {
                id: s.last_id,
                state: ScanState::Queued,
                paths: request.paths,
                files_seen: 0,
                files_hashed: 0,
                flagged: None,
                started_at: now(),
                finished_at: None,
            };
            s.scans.push(scan.clone());
            scan
        };
        self.emit(Event::Scan { scan: scan.clone() });
        Ok(scan)
    }

    async fn list_scans(&self) -> Result<Vec<ScanInfo>> {
        Ok(self.lock().scans.clone())
    }

    async fn get_scan(&self, id: u64) -> Result<ScanInfo> {
        self.lock()
            .scans
            .iter()
            .find(|s| s.id == id)
            .cloned()
            .ok_or(BackendError::NotFound)
    }

    async fn cancel_scan(&self, id: u64) -> Result<ScanInfo> {
        self.end(id, ScanState::Cancelled)
    }

    async fn search(&self, query: SearchQuery) -> Result<SearchPage> {
        let start: usize = match &query.cursor {
            Some(c) => c
                .parse()
                .map_err(|_| BackendError::Invalid("bad cursor".into()))?,
            None => 0,
        };
        let needle = query.q.to_lowercase();
        let limit = query.page_size() as usize;
        let s = self.lock();
        let mut hits = s
            .files
            .iter()
            .filter(|f| f.path.to_lowercase().contains(&needle) || has_hash(f, &needle))
            .skip(start);
        let items: Vec<_> = hits.by_ref().take(limit).cloned().collect();
        let next_cursor = hits.next().map(|_| (start + limit).to_string());
        Ok(SearchPage { items, next_cursor })
    }

    async fn lookup_hash(&self, hash: String) -> Result<HashReport> {
        let files: Vec<_> = self
            .lock()
            .files
            .iter()
            .filter(|f| has_hash(f, &hash))
            .cloned()
            .collect();
        // The worst verdict wins.
        let verdict = [Verdict::KnownBad, Verdict::Suspicious, Verdict::Pending]
            .into_iter()
            .find(|v| files.iter().any(|f| f.verdict == *v))
            .or_else(|| files.first().map(|f| f.verdict))
            .unwrap_or(Verdict::Unknown);
        Ok(HashReport {
            hash,
            verdict,
            files,
        })
    }

    async fn nodes(&self) -> Result<Vec<NodeStatus>> {
        Ok(self.lock().nodes.clone())
    }

    async fn pause_scan(&self, id: u64) -> Result<ScanInfo> {
        self.hold(id, true)
    }

    async fn resume_scan(&self, id: u64) -> Result<ScanInfo> {
        self.hold(id, false)
    }

    async fn checklist(&self) -> Result<Vec<String>> {
        Ok(self.lock().checklist.iter().cloned().collect())
    }

    async fn tick_checklist(&self, id: String, on: bool) -> Result<Vec<String>> {
        {
            let mut s = self.lock();
            if on {
                s.checklist.insert(id);
            } else {
                s.checklist.remove(&id);
            }
        }
        self.checklist().await
    }

    async fn detections(&self, limit: u32) -> Result<Vec<FileRecord>> {
        let s = self.lock();
        let bad = |f: &&FileRecord| matches!(f.verdict, Verdict::KnownBad | Verdict::Suspicious);
        Ok(s.files
            .iter()
            .filter(bad)
            .take(limit as usize)
            .cloned()
            .collect())
    }

    async fn quotas(&self) -> Result<Vec<Quota>> {
        Ok(self.lock().quotas.clone())
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, verdict: Verdict) -> FileRecord {
        FileRecord {
            path: path.into(),
            sha256: Some("a".repeat(64)),
            sha1: Some("b".repeat(40)),
            md5: Some("c".repeat(32)),
            ssdeep: None,
            mime: None,
            verdict,
            sources: Vec::new(),
            node: "local".into(),
            ..FileRecord::default()
        }
    }

    async fn scan(b: &MemoryBackend) -> u64 {
        b.start_scan(ScanRequest::new(["/x"])).await.unwrap().id
    }

    #[tokio::test]
    async fn counters_and_events() {
        let b = MemoryBackend::default();
        let mut rx = b.subscribe();
        let id = scan(&b).await;
        b.add_file(id, file("/x/evil", Verdict::KnownBad)).unwrap();
        b.add_file(id, file("/x/ok", Verdict::KnownSoftware))
            .unwrap();
        let s = b.get_scan(id).await.unwrap();
        assert_eq!((s.files_seen, s.files_hashed, s.flagged), (2, 2, Some(1)));
        assert_eq!(s.state, ScanState::Running);
        assert!(matches!(rx.recv().await.unwrap(), Event::Scan { .. }));
        assert!(matches!(rx.recv().await.unwrap(), Event::Detection { .. }));
    }

    #[tokio::test]
    async fn finished_scans_do_not_change() {
        let b = MemoryBackend::new();
        let id = scan(&b).await;
        let cancelled = b.cancel_scan(id).await.unwrap();
        assert_eq!(cancelled.state, ScanState::Cancelled);
        assert!(cancelled.finished_at.is_some());
        assert!(matches!(
            b.cancel_scan(id).await,
            Err(BackendError::Conflict(_))
        ));
        assert!(matches!(b.finish(id), Err(BackendError::Conflict(_))));
        assert!(b.add_file(id, file("/x", Verdict::Unknown)).is_err());
        assert!(matches!(
            b.cancel_scan(99).await,
            Err(BackendError::NotFound)
        ));
        assert!(matches!(b.get_scan(99).await, Err(BackendError::NotFound)));
    }

    #[tokio::test]
    async fn scan_limit() {
        let b = MemoryBackend::new();
        for _ in 0..MemoryBackend::MAX_SCANS {
            scan(&b).await;
        }
        let e = b.start_scan(ScanRequest::new(["/x"])).await;
        assert!(matches!(e, Err(BackendError::Unavailable(_))));
        assert_eq!(
            b.list_scans().await.unwrap().len(),
            MemoryBackend::MAX_SCANS
        );
    }

    #[tokio::test]
    async fn finished_scans_make_room_and_ids_are_not_reused() {
        let b = MemoryBackend::new();
        for _ in 0..MemoryBackend::MAX_SCANS {
            scan(&b).await;
        }
        b.cancel_scan(2).await.unwrap();
        assert_eq!(scan(&b).await, MemoryBackend::MAX_SCANS as u64 + 1);
        assert!(matches!(b.get_scan(2).await, Err(BackendError::NotFound)));
        assert!(b.get_scan(1).await.is_ok());
    }

    #[tokio::test]
    async fn pause_and_resume() {
        let b = MemoryBackend::new();
        let id = scan(&b).await;
        assert!(matches!(
            b.resume_scan(id).await,
            Err(BackendError::Conflict(_))
        ));
        assert_eq!(b.pause_scan(id).await.unwrap().state, ScanState::Paused);
        assert!(b.pause_scan(id).await.is_err());
        assert!(b.add_file(id, file("/x", Verdict::Unknown)).is_err());
        assert_eq!(b.resume_scan(id).await.unwrap().state, ScanState::Queued);
        b.add_file(id, file("/x", Verdict::Unknown)).unwrap();
        b.pause_scan(id).await.unwrap();
        assert_eq!(b.resume_scan(id).await.unwrap().state, ScanState::Running);
        b.pause_scan(id).await.unwrap();
        assert_eq!(b.cancel_scan(id).await.unwrap().state, ScanState::Cancelled);
        assert!(b.pause_scan(id).await.is_err());
    }

    #[tokio::test]
    async fn checklist_ticks() {
        let b = MemoryBackend::new();
        assert_eq!(b.tick_checklist("b".into(), true).await.unwrap(), ["b"]);
        assert_eq!(
            b.tick_checklist("a".into(), true).await.unwrap(),
            ["a", "b"]
        );
        assert_eq!(b.tick_checklist("b".into(), false).await.unwrap(), ["a"]);
        assert!(matches!(
            b.quarantine_items().await,
            Err(BackendError::Unavailable(_))
        ));
        assert!(b.tick_item(1, true).await.is_err());
    }

    #[tokio::test]
    async fn detections_and_quotas() {
        let b = MemoryBackend::new();
        let id = scan(&b).await;
        b.add_file(id, file("/ok", Verdict::KnownSoftware)).unwrap();
        b.add_file(id, file("/bad", Verdict::KnownBad)).unwrap();
        b.add_file(id, file("/odd", Verdict::Suspicious)).unwrap();
        assert_eq!(b.detections(10).await.unwrap().len(), 2);
        assert_eq!(b.detections(1).await.unwrap()[0].path, "/bad");
        assert!(b.quotas().await.unwrap().is_empty());
        let quota = Quota {
            source: "virustotal".into(),
            used_today: 1,
            used_last_minute: 1,
            daily_limit: Some(500),
            per_minute_limit: Some(4),
        };
        b.set_quotas(vec![quota.clone()]);
        assert_eq!(b.quotas().await.unwrap(), vec![quota]);
    }

    #[tokio::test]
    async fn search_pages() {
        let b = MemoryBackend::new();
        let id = scan(&b).await;
        for i in 0..5 {
            b.add_file(id, file(&format!("/x/File{i}"), Verdict::Unknown))
                .unwrap();
        }
        let mut q = SearchQuery::new("file");
        q.limit = Some(2);
        let mut seen = Vec::new();
        loop {
            let page = b.search(q.clone()).await.unwrap();
            seen.extend(page.items.into_iter().map(|f| f.path));
            match page.next_cursor {
                Some(c) => q.cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(seen.len(), 5);
        q.cursor = Some("nope".into());
        assert!(matches!(b.search(q).await, Err(BackendError::Invalid(_))));
    }

    #[tokio::test]
    async fn lookup_takes_the_worst_verdict() {
        let b = MemoryBackend::new();
        let id = scan(&b).await;
        let unknown = b.lookup_hash("a".repeat(64)).await.unwrap();
        assert_eq!(unknown.verdict, Verdict::Unknown);
        b.add_file(id, file("/good", Verdict::KnownSoftware))
            .unwrap();
        assert_eq!(
            b.lookup_hash("c".repeat(32)).await.unwrap().verdict,
            Verdict::KnownSoftware
        );
        b.add_file(id, file("/bad", Verdict::KnownBad)).unwrap();
        let r = b.lookup_hash("b".repeat(40)).await.unwrap();
        assert_eq!((r.verdict, r.files.len()), (Verdict::KnownBad, 2));
    }

    #[tokio::test]
    async fn nodes_are_replaced_by_id() {
        let b = MemoryBackend::new();
        let mut n = b.nodes().await.unwrap()[0].clone();
        n.uptime_secs = 5;
        b.set_node(n.clone());
        n.id = "other".into();
        b.set_node(n);
        let nodes = b.nodes().await.unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].uptime_secs, 5);
    }
}
