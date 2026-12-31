//! JSON types shared by the HTTP API, the socket API and the client.
// 2026-12-31 Claude: kept separate from the engine's types so the wire format
// only changes on purpose.
use serde::{Deserialize, Serialize};

/// What the scanner believes about a file.
///
/// ```
/// use glorfindel_api::Verdict;
/// assert_eq!(serde_json::to_string(&Verdict::KnownBad).unwrap(), "\"known_bad\"");
/// // None of the verdicts means clean, on purpose.
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Verdict {
    /// Published software, as NSRL and CIRCL list it. Those lists include
    /// hacking tools, so this does **not** mean safe.
    KnownSoftware,
    /// A source examined it and reported nothing. Not proof of safety.
    NoDetections,
    /// Listed by a known-bad source.
    KnownBad,
    /// Some signal, not conclusive.
    Suspicious,
    /// Nothing is known.
    #[default]
    Unknown,
    /// A lookup is queued.
    Pending,
    /// Seen on one of these computers before. This does **not** mean safe.
    SeenBefore,
}

/// Body of `POST /v1/scans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanRequest {
    /// Folders or files to scan, on this computer.
    pub paths: Vec<String>,
}

impl ScanRequest {
    /// Most paths accepted in one request.
    pub const MAX_PATHS: usize = 64;
    /// Longest accepted path, in bytes.
    pub const MAX_PATH_LEN: usize = 4096;

    /// Builds a request from anything that yields strings.
    ///
    /// ```
    /// let r = glorfindel_api::ScanRequest::new(["/tmp"]);
    /// assert!(r.validate().is_ok());
    /// ```
    pub fn new<I: IntoIterator<Item = S>, S: Into<String>>(paths: I) -> Self {
        Self {
            paths: paths.into_iter().map(Into::into).collect(),
        }
    }

    /// Checks the limits; the error text is safe to show to the caller.
    pub fn validate(&self) -> Result<(), String> {
        if self.paths.is_empty() || self.paths.len() > Self::MAX_PATHS {
            return Err(format!("paths must hold 1 to {} entries", Self::MAX_PATHS));
        }
        for p in &self.paths {
            if p.is_empty() || p.len() > Self::MAX_PATH_LEN || p.contains('\0') {
                return Err("each path must be non-empty, short enough and free of NUL".into());
            }
        }
        Ok(())
    }
}

/// Lifecycle of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanState {
    /// Accepted, not started.
    Queued,
    /// Walking and hashing.
    Running,
    /// Held by a caller until resumed. Scans queued behind it wait.
    Paused,
    /// Finished normally.
    Completed,
    /// Stopped by a caller.
    Cancelled,
    /// Stopped by an error.
    Failed,
}

impl ScanState {
    /// True once the scan can no longer change.
    pub fn is_finished(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled | Self::Failed)
    }
}

/// Progress of one scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanInfo {
    /// Identifier, unique while the server runs.
    pub id: u64,
    /// Current state.
    pub state: ScanState,
    /// Requested paths.
    pub paths: Vec<String>,
    /// Files found so far.
    pub files_seen: u64,
    /// Files hashed so far.
    pub files_hashed: u64,
    /// Files already known to be bad or suspicious. `None` does **not** mean
    /// clean: it means nothing on record says otherwise, and scanning alone
    /// asks no outside source.
    pub flagged: Option<u64>,
    /// Start time, seconds since the Unix epoch.
    pub started_at: u64,
    /// End time, if finished.
    pub finished_at: Option<u64>,
}

/// One file known to the scanner. Times are seconds since the Unix epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    /// Full path.
    pub path: String,
    /// SHA-256, lowercase hex; `None` if the file could not be read.
    pub sha256: Option<String>,
    /// SHA-1, lowercase hex.
    pub sha1: Option<String>,
    /// MD5, lowercase hex.
    pub md5: Option<String>,
    /// SSDEEP fuzzy hash.
    pub ssdeep: Option<String>,
    /// MIME type from content.
    pub mime: Option<String>,
    /// Current verdict.
    pub verdict: Verdict,
    /// What each source said; empty if none was asked.
    #[serde(default)]
    pub sources: Vec<SourceOpinion>,
    /// Identifier of the computer the file is on.
    #[serde(default)]
    pub node: String,
    /// When the file was created, if the file system records it.
    #[serde(default)]
    pub created: Option<u64>,
    /// When the contents last changed.
    #[serde(default)]
    pub modified: Option<u64>,
    /// When the file was last read; often switched off or delayed.
    #[serde(default)]
    pub accessed: Option<u64>,
    /// When the scanner last recorded this path. A file that has not changed
    /// keeps the older date.
    #[serde(default)]
    pub last_seen: Option<u64>,
    /// Engines, or failing that sources, that call it bad or suspicious.
    #[serde(default)]
    pub hits: u32,
    /// Paths on this computer with these contents.
    #[serde(default)]
    pub seen: u64,
    /// Computers that have these contents; `None` until the network reports it.
    #[serde(default)]
    pub nodes_seen: Option<u32>,
    /// Names the sources give the malware.
    #[serde(default)]
    pub virus_names: Vec<String>,
}

/// A file held for a person to decide on, and what happened to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItem {
    /// Identifier used to tick it and to act on it.
    pub id: i64,
    /// Original location.
    pub path: String,
    /// SHA-256 of the judged contents.
    pub sha256: String,
    /// The tick box. A tick alone never moves anything.
    pub selected: bool,
    /// `flagged`, `in_progress`, `quarantined`, `restored` or `purged`.
    pub state: String,
    /// Who flagged it.
    pub source: String,
    /// Why.
    pub reason: String,
    /// Why the last attempt failed.
    pub last_error: Option<String>,
}

/// What to do with ticked files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineAction {
    /// Move into the vault. Can be undone.
    Quarantine,
    /// Put back.
    Restore,
    /// Delete the vault copy for good.
    Purge,
    /// Finish moves that a crash cut short. `ids` must name every item whose
    /// state is `in_progress`.
    Recover,
}

/// Body of `POST /v1/quarantine/apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyRequest {
    /// What to do.
    pub action: QuarantineAction,
    /// Exactly the items the person approved.
    pub ids: Vec<i64>,
    /// Must be `true`: a person has confirmed.
    #[serde(default)]
    pub confirm: bool,
}

impl ApplyRequest {
    /// Most items in one request.
    pub const MAX_IDS: usize = 500;

    /// Refuses anything a person has not confirmed.
    ///
    /// ```
    /// use glorfindel_api::{ApplyRequest, QuarantineAction};
    /// let mut r = ApplyRequest { action: QuarantineAction::Quarantine, ids: vec![1], confirm: false };
    /// assert!(r.validate().is_err());
    /// r.confirm = true;
    /// assert!(r.validate().is_ok());
    /// ```
    pub fn validate(&self) -> Result<(), String> {
        if !self.confirm {
            return Err("confirm must be true; nothing was changed".into());
        }
        if self.ids.is_empty() || self.ids.len() > Self::MAX_IDS {
            return Err(format!("ids must hold 1 to {} entries", Self::MAX_IDS));
        }
        Ok(())
    }
}

/// Result for one item of an [`ApplyRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyResult {
    /// The item.
    pub id: i64,
    /// Why it failed; `None` means it worked.
    pub error: Option<String>,
}

/// Body of the two tick routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tick {
    /// Ticked or not.
    pub on: bool,
}

/// True for a usable checklist entry id.
pub fn valid_checklist_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// One source's answer about a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceOpinion {
    /// Short name, such as `virustotal`.
    pub source: String,
    /// Its answer.
    pub verdict: Verdict,
    /// Text for people, such as `3 of 72 engines`.
    pub detail: String,
}

/// How much of a source's request allowance is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quota {
    /// Short name of the source.
    pub source: String,
    /// Requests since midnight UTC.
    pub used_today: u64,
    /// Requests in the last 60 seconds.
    pub used_last_minute: u64,
    /// Daily allowance, if known.
    pub daily_limit: Option<u64>,
    /// Per-minute allowance, if known.
    pub per_minute_limit: Option<u64>,
}

/// Query string of `GET /v1/search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchQuery {
    /// Text to find.
    pub q: String,
    /// Page size; see [`SearchQuery::page_size`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// `next_cursor` from the previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

impl SearchQuery {
    /// Page size when none is given.
    pub const DEFAULT_LIMIT: u32 = 50;
    /// Largest page served.
    pub const MAX_LIMIT: u32 = 500;
    /// Longest search text, in bytes.
    pub const MAX_Q: usize = 256;

    /// First page for `q`.
    pub fn new(q: impl Into<String>) -> Self {
        Self {
            q: q.into(),
            limit: None,
            cursor: None,
        }
    }

    /// The limit clamped to `1..=MAX_LIMIT`.
    ///
    /// ```
    /// let mut q = glorfindel_api::SearchQuery::new("x");
    /// q.limit = Some(1_000_000);
    /// assert_eq!(q.page_size(), 500);
    /// ```
    pub fn page_size(&self) -> u32 {
        self.limit
            .unwrap_or(Self::DEFAULT_LIMIT)
            .clamp(1, Self::MAX_LIMIT)
    }

    /// Checks the search text.
    pub fn validate(&self) -> Result<(), String> {
        if self.q.is_empty() || self.q.len() > Self::MAX_Q {
            return Err(format!("q must be 1 to {} bytes", Self::MAX_Q));
        }
        Ok(())
    }
}

/// One page of search results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchPage {
    /// Matches.
    pub items: Vec<FileRecord>,
    /// Pass back as `cursor`; `None` on the last page.
    pub next_cursor: Option<String>,
}

/// Result of a hash lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashReport {
    /// The hash asked about, lowercase.
    pub hash: String,
    /// Verdict for it.
    pub verdict: Verdict,
    /// Files on record with this hash.
    pub files: Vec<FileRecord>,
}

/// Role of a computer in the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    /// Longest running; holds the full database.
    Leader,
    /// Everyone else.
    Follower,
}

/// Status of one computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    /// Stable identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Leader or follower.
    pub role: NodeRole,
    /// Whether it answered recently.
    pub online: bool,
    /// Uptime in seconds.
    pub uptime_secs: u64,
}

/// A live update.
///
/// ```
/// use glorfindel_api::Event;
/// let json = serde_json::to_value(Event::Lagged { missed: 3 }).unwrap();
/// assert_eq!(json, serde_json::json!({"type": "lagged", "missed": 3}));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
// Events are few and short-lived, so their size does not matter.
#[allow(clippy::large_enum_variant)]
pub enum Event {
    /// A scan started, progressed or finished.
    Scan {
        /// Its latest state.
        scan: ScanInfo,
    },
    /// A file got a bad or suspicious verdict.
    Detection {
        /// Which scan found it.
        scan_id: u64,
        /// The file.
        file: FileRecord,
    },
    /// A computer changed status.
    Node {
        /// Its latest status.
        node: NodeStatus,
    },
    /// The listener was too slow and lost events; re-read the state.
    Lagged {
        /// How many were dropped.
        missed: u64,
    },
    /// An event type newer than this program. Ignore it.
    #[serde(other)]
    Unsupported,
}

/// Version of the wire format. It rises when a change could break a client.
pub const API_VERSION: u32 = 1;

/// A hex digest of a supported length, lowercased; `None` otherwise.
///
/// ```
/// use glorfindel_api::normalize_hash;
/// assert_eq!(normalize_hash(&"A".repeat(32)), Some("a".repeat(32)));
/// assert_eq!(normalize_hash("abc"), None);
/// ```
pub fn normalize_hash(s: &str) -> Option<String> {
    let ok = matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then(|| s.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_request_limits() {
        assert!(ScanRequest::new(Vec::<String>::new()).validate().is_err());
        assert!(ScanRequest::new([""]).validate().is_err());
        assert!(ScanRequest::new(["a\0b"]).validate().is_err());
        assert!(
            ScanRequest::new(["x".repeat(ScanRequest::MAX_PATH_LEN + 1)])
                .validate()
                .is_err()
        );
        assert!(
            ScanRequest::new(["x".repeat(ScanRequest::MAX_PATH_LEN)])
                .validate()
                .is_ok()
        );
        assert!(
            ScanRequest::new(vec!["a"; ScanRequest::MAX_PATHS])
                .validate()
                .is_ok()
        );
        assert!(
            ScanRequest::new(vec!["a"; ScanRequest::MAX_PATHS + 1])
                .validate()
                .is_err()
        );
    }

    #[test]
    fn scan_request_rejects_unknown_fields() {
        assert!(serde_json::from_str::<ScanRequest>(r#"{"paths":["a"],"upload":true}"#).is_err());
    }

    #[test]
    fn finished_states() {
        use ScanState::*;
        assert!(!Queued.is_finished() && !Running.is_finished());
        assert!(Completed.is_finished() && Cancelled.is_finished() && Failed.is_finished());
    }

    #[test]
    fn page_size_is_clamped() {
        let mut q = SearchQuery::new("a");
        assert_eq!(q.page_size(), SearchQuery::DEFAULT_LIMIT);
        q.limit = Some(0);
        assert_eq!(q.page_size(), 1);
        q.limit = Some(7);
        assert_eq!(q.page_size(), 7);
    }

    #[test]
    fn search_text_limits() {
        assert!(SearchQuery::new("").validate().is_err());
        assert!(
            SearchQuery::new("x".repeat(SearchQuery::MAX_Q))
                .validate()
                .is_ok()
        );
        assert!(
            SearchQuery::new("x".repeat(SearchQuery::MAX_Q + 1))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn hashes() {
        for n in [32, 40, 64] {
            assert_eq!(normalize_hash(&"F".repeat(n)), Some("f".repeat(n)));
        }
        for bad in ["", "zz", &"g".repeat(32), &"a".repeat(33), &"é".repeat(16)] {
            assert_eq!(normalize_hash(bad), None, "{bad}");
        }
    }

    #[test]
    fn newer_event_types_do_not_break_old_clients() {
        let e: Event = serde_json::from_str(r#"{"type":"from_the_future","x":1}"#).unwrap();
        assert_eq!(e, Event::Unsupported);
    }

    #[test]
    fn events_round_trip() {
        let node = NodeStatus {
            id: "1".into(),
            name: "pc".into(),
            role: NodeRole::Leader,
            online: true,
            uptime_secs: 9,
        };
        let e = Event::Node { node };
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains(r#""type":"node""#) && s.contains(r#""role":"leader""#));
        assert_eq!(serde_json::from_str::<Event>(&s).unwrap(), e);
    }
}
