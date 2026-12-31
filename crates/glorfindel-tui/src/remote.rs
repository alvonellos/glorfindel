//! [`DataSource`] backed by the local scanner's API.
//!
//! 2026-12-31 Claude (for alvonellos): a background thread does all the network work
//! and leaves its latest copy behind, so the screens never wait on a socket.
//! It polls instead of using the event stream: a poll cannot miss an update,
//! and half a second is fast enough for a person.

use std::net::SocketAddr;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use glorfindel_api as api;
use glorfindel_api::client::{Client, ClientError};

use crate::app::SEARCH_LIMIT;
use crate::model::{FileRecord, History, Node, Quota, ScanPhase, ScanStatus, Verdict};
use crate::source::DataSource;

const POLL: Duration = Duration::from_millis(500);

/// Turns a verdict from the API into one on screen. A verdict this program does
/// not know is shown as an error, never as anything reassuring.
///
/// ```
/// use glorfindel_tui::{model::Verdict, remote::verdict};
/// use glorfindel_api::Verdict as Api;
/// assert_eq!(verdict(Api::KnownBad, true), Verdict::Malicious);
/// assert_eq!(verdict(Api::Unknown, false), Verdict::NotChecked);
/// assert_eq!(verdict(Api::Unknown, true), Verdict::NotFound);
/// ```
pub fn verdict(v: api::Verdict, asked: bool) -> Verdict {
    match v {
        api::Verdict::KnownBad => Verdict::Malicious,
        api::Verdict::Suspicious => Verdict::Suspicious,
        api::Verdict::Pending => Verdict::Pending,
        api::Verdict::SeenBefore => Verdict::SeenBefore,
        api::Verdict::KnownSoftware => Verdict::KnownSoftware,
        api::Verdict::NoDetections => Verdict::NoDetections,
        api::Verdict::Unknown if asked => Verdict::NotFound,
        api::Verdict::Unknown => Verdict::NotChecked,
        _ => Verdict::Error,
    }
}

fn file(f: api::FileRecord) -> FileRecord {
    let said: Vec<String> = f
        .sources
        .iter()
        .map(|s| format!("{}: {}", s.source, s.detail))
        .collect();
    FileRecord {
        verdict: verdict(f.verdict, !f.sources.is_empty()),
        path: f.path,
        sha256: f.sha256.unwrap_or_default(),
        mime: f.mime.unwrap_or_else(|| "unknown".to_string()),
        detections: None,
        source: if said.is_empty() {
            "none asked".to_string()
        } else {
            said.join("; ")
        },
        node: f.node,
        history: History {
            created: f.created,
            accessed: f.accessed,
            modified: f.modified,
            // Zero comes from a server that does not count, not from a real count.
            seen: (f.seen > 0).then(|| u32::try_from(f.seen).unwrap_or(u32::MAX)),
            nodes_seen: f.nodes_seen,
            last_seen: f.last_seen,
            names: f.virus_names,
        },
    }
}

/// Fill in dates the server does not know. It is on this computer, so they can be
/// read directly. What it recorded comes first: the file may have changed since.
/// Reading metadata does not change a file's access time.
fn dated(mut f: FileRecord) -> FileRecord {
    let secs = |t: std::io::Result<std::time::SystemTime>| {
        t.ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
    };
    if let Ok(meta) = std::fs::symlink_metadata(&f.path) {
        let history = &mut f.history;
        history.created = history.created.or(secs(meta.created()));
        history.accessed = history.accessed.or(secs(meta.accessed()));
        history.modified = history.modified.or(secs(meta.modified()));
    }
    f
}

fn scan(s: Option<&api::ScanInfo>) -> ScanStatus {
    let Some(s) = s else {
        return Snapshot::default().scan;
    };
    let phase = match s.state {
        api::ScanState::Queued | api::ScanState::Running => ScanPhase::Running,
        api::ScanState::Paused => ScanPhase::Paused,
        api::ScanState::Completed => ScanPhase::Done,
        api::ScanState::Cancelled => ScanPhase::Cancelled,
        api::ScanState::Failed => ScanPhase::Failed,
    };
    ScanStatus {
        phase,
        root: s.paths.join(", "),
        // Seen, not hashed: a file that has not changed is done without hashing.
        files_done: s.files_seen,
        // While walking, "seen" is not the total yet, so no percentage is shown.
        files_total: (phase == ScanPhase::Done).then_some(s.files_seen),
        current: String::new(),
        // Null means nothing is known against them, not that they are clean.
        flagged: s.flagged.unwrap_or(0),
    }
}

fn quota(all: &[api::Quota]) -> Option<Quota> {
    let q = all.iter().find(|q| q.source == "virustotal")?;
    let small = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
    Some(Quota {
        day_used: small(q.used_today),
        day_limit: small(q.daily_limit?),
        minute_limit: small(q.per_minute_limit.unwrap_or(0)),
    })
}

fn node(n: api::NodeStatus) -> Node {
    Node {
        you: n.id == "local",
        name: n.name,
        leader: n.role == api::NodeRole::Leader,
        online: n.online,
        uptime_secs: n.uptime_secs,
        files_hashed: None,
    }
}

/// Everything the screens show, as last fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot {
    connected: bool,
    scan_id: Option<u64>,
    scan: ScanStatus,
    files: Vec<FileRecord>,
    note: Option<String>,
    quota: Option<Quota>,
    nodes: Vec<Node>,
    query: String,
    hits: Vec<FileRecord>,
}

impl Default for Snapshot {
    fn default() -> Self {
        Snapshot {
            connected: false,
            scan_id: None,
            scan: ScanStatus {
                phase: ScanPhase::Idle,
                root: String::new(),
                files_done: 0,
                files_total: None,
                current: String::new(),
                flagged: 0,
            },
            files: Vec::new(),
            note: Some("not connected yet".to_string()),
            quota: None,
            nodes: Vec::new(),
            query: String::new(),
            hits: Vec::new(),
        }
    }
}

#[derive(Default)]
struct Shared {
    latest: Snapshot,
    wanted: String,
    error: Option<String>,
}

enum Command {
    Start(String),
    Cancel(u64),
    Pause(u64),
    Resume(u64),
    Wake,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fetches one new snapshot. A failed call keeps the previous value and marks
/// the whole snapshot as not connected, so old data is never shown as current.
async fn refresh(client: &Client, old: &Snapshot, wanted: &str) -> Result<Snapshot, ClientError> {
    let scans = client.list_scans().await?;
    let latest = scans.iter().max_by_key(|s| s.id);
    let (files, note) = match client.detections().await {
        Ok(found) => (found.into_iter().map(file).map(dated).collect(), None),
        Err(ClientError::Api(e)) if e.code == api::ErrorCode::Unavailable => {
            (Vec::new(), Some(e.message))
        }
        Err(e) => return Err(e),
    };
    let hits = if wanted.is_empty() {
        Vec::new()
    } else if wanted.len() > api::SearchQuery::MAX_Q {
        old.hits.clone()
    } else {
        let mut query = api::SearchQuery::new(wanted);
        query.limit = u32::try_from(SEARCH_LIMIT).ok();
        client
            .search(&query)
            .await?
            .items
            .into_iter()
            .map(file)
            .map(dated)
            .collect()
    };
    Ok(Snapshot {
        connected: true,
        scan_id: latest.map(|s| s.id),
        scan: scan(latest),
        files,
        note,
        quota: quota(&client.quotas().await?),
        nodes: client.nodes().await?.into_iter().map(node).collect(),
        query: wanted.to_string(),
        hits,
    })
}

fn worker(client: Client, shared: Arc<Mutex<Shared>>, commands: Receiver<Command>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            lock(&shared).error = Some(format!("Cannot start networking: {e}"));
            return;
        }
    };
    let mut command = Some(Command::Wake);
    loop {
        let failed = runtime.block_on(async {
            let done = match command.take() {
                Some(Command::Start(path)) => client
                    .start_scan(&api::ScanRequest::new([path]))
                    .await
                    .map(drop),
                Some(Command::Cancel(id)) => client.cancel_scan(id).await.map(drop),
                Some(Command::Pause(id)) => client.pause_scan(id).await.map(drop),
                Some(Command::Resume(id)) => client.resume_scan(id).await.map(drop),
                Some(Command::Wake) | None => Ok(()),
            };
            done.err()
        });
        let (old, wanted) = {
            let s = lock(&shared);
            (s.latest.clone(), s.wanted.clone())
        };
        let fresh = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), refresh(&client, &old, &wanted)).await
        });
        {
            let mut s = lock(&shared);
            if let Some(e) = failed {
                s.error = Some(e.to_string());
            }
            match fresh {
                Ok(Ok(snapshot)) => s.latest = snapshot,
                Ok(Err(e)) => {
                    s.latest.connected = false;
                    s.latest.note = Some(e.to_string());
                }
                Err(_) => {
                    s.latest.connected = false;
                    s.latest.note = Some("the scanner did not answer".to_string());
                }
            }
        }
        command = match commands.recv_timeout(POLL) {
            Ok(c) => Some(c),
            Err(RecvTimeoutError::Timeout) => None,
            // The interface is gone, so stop.
            Err(RecvTimeoutError::Disconnected) => return,
        };
    }
}

/// Live data from a running `glorfindel-server`.
pub struct ApiSource {
    shared: Arc<Mutex<Shared>>,
    commands: Sender<Command>,
    now: Snapshot,
    revision: u64,
}

impl ApiSource {
    /// Starts fetching from the server at `addr`. Returns at once.
    pub fn connect(addr: SocketAddr, token: api::Token) -> std::io::Result<Self> {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (commands, receiver) = mpsc::channel();
        let client = Client::new(addr, token);
        let theirs = Arc::clone(&shared);
        thread::Builder::new()
            .name("glorfindel-api".into())
            .spawn(move || worker(client, theirs, receiver))?;
        Ok(ApiSource {
            shared,
            commands,
            now: Snapshot::default(),
            revision: 0,
        })
    }

    fn send(&self, command: Command) -> Result<(), String> {
        if !self.now.connected {
            return Err("Not connected to the scanner".to_string());
        }
        self.commands
            .send(command)
            .map_err(|_| "The connection has stopped".to_string())
    }
}

impl DataSource for ApiSource {
    fn name(&self) -> &str {
        if self.now.connected {
            "LIVE"
        } else {
            "NOT CONNECTED"
        }
    }

    fn connected(&self) -> bool {
        self.now.connected
    }

    fn tick(&mut self) {
        let shared = lock(&self.shared);
        if shared.latest != self.now {
            self.now = shared.latest.clone();
            self.revision += 1;
        }
    }

    fn scan(&self) -> &ScanStatus {
        &self.now.scan
    }

    fn files(&self) -> &[FileRecord] {
        &self.now.files
    }

    fn files_note(&self) -> Option<&str> {
        self.now.note.as_deref()
    }

    fn only_flagged(&self) -> bool {
        true
    }

    fn take_error(&mut self) -> Option<String> {
        lock(&self.shared).error.take()
    }

    fn revision(&self) -> u64 {
        self.revision
    }

    fn quota(&self) -> Option<Quota> {
        self.now.quota
    }

    fn nodes(&self) -> &[Node] {
        &self.now.nodes
    }

    fn search(&self, query: &str, limit: usize) -> Vec<FileRecord> {
        let mut shared = lock(&self.shared);
        if shared.wanted != query {
            shared.wanted = query.to_string();
            drop(shared);
            // Fetch now rather than at the next poll; failure only delays it.
            let _ = self.commands.send(Command::Wake);
        }
        // Results for an older query are not results for this one.
        if self.now.query == query {
            self.now.hits.iter().take(limit).cloned().collect()
        } else {
            Vec::new()
        }
    }

    fn start_scan(&mut self, root: &str) -> Result<(), String> {
        if root.trim().is_empty() {
            return Err("Type a folder to scan".to_string());
        }
        self.send(Command::Start(root.trim().to_string()))
    }

    fn cancel_scan(&mut self) -> Result<(), String> {
        match self.now.scan_id {
            Some(id) if matches!(self.now.scan.phase, ScanPhase::Running | ScanPhase::Paused) => {
                self.send(Command::Cancel(id))
            }
            _ => Err("No scan is running".to_string()),
        }
    }

    fn toggle_pause(&mut self) -> Result<bool, String> {
        match (self.now.scan_id, self.now.scan.phase) {
            (Some(id), ScanPhase::Running) => self.send(Command::Pause(id)).map(|()| true),
            (Some(id), ScanPhase::Paused) => self.send(Command::Resume(id)).map(|()| false),
            _ => Err("No scan is running".to_string()),
        }
    }
}
