//! The data the screens show.
//!
//! 2026-12-31 Claude (for alvonellos): these are view types owned by the interface.
//! The API crate has its own wire types; an adapter converts them, so a change
//! to the protocol does not ripple into every screen.

/// What is known about one file.
///
/// There is deliberately no "clean" verdict: zero detections and "never heard
/// of it" do not show that a file is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Engines or a bad-hash list say it is malware.
    Malicious,
    /// Some engines flag it.
    Suspicious,
    /// Lookup failed, so nothing is known.
    Error,
    /// No source has this hash.
    NotFound,
    /// Waiting for a lookup, for example because quota ran out.
    Pending,
    /// Not looked up on purpose (policy or secrets exclusion).
    NotChecked,
    /// Sources know the hash and report nothing.
    NoDetections,
    /// On a known-good list such as NSRL.
    KnownGood,
}

impl Verdict {
    /// All verdicts, worst first.
    pub const ALL: [Verdict; 8] = [
        Verdict::Malicious,
        Verdict::Suspicious,
        Verdict::Error,
        Verdict::NotFound,
        Verdict::Pending,
        Verdict::NotChecked,
        Verdict::NoDetections,
        Verdict::KnownGood,
    ];

    /// Text label. Colour is never the only signal.
    ///
    /// ```
    /// use glorfindel_tui::model::Verdict;
    /// assert_eq!(Verdict::NotFound.label(), "NOT FOUND");
    /// assert!(Verdict::ALL.iter().all(|v| !v.label().contains("CLEAN")));
    /// ```
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Malicious => "MALICIOUS",
            Verdict::Suspicious => "SUSPICIOUS",
            Verdict::Error => "ERROR",
            Verdict::NotFound => "NOT FOUND",
            Verdict::Pending => "PENDING",
            Verdict::NotChecked => "NOT CHECKED",
            Verdict::NoDetections => "NO DETECTIONS",
            Verdict::KnownGood => "KNOWN GOOD",
        }
    }
}

/// One scanned file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    /// Full path exactly as found. Never print it unsanitised.
    pub path: String,
    /// SHA-256 in hex.
    pub sha256: String,
    /// Detected MIME type.
    pub mime: String,
    /// Current verdict.
    pub verdict: Verdict,
    /// Engines that flagged it and engines that looked, when known.
    pub detections: Option<(u32, u32)>,
    /// Who supplied the verdict, such as `VirusTotal` or `NSRL`.
    pub source: String,
    /// Computer the file is on.
    pub node: String,
}

/// Where a scan is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPhase {
    /// Nothing started yet.
    Idle,
    /// Walking and hashing.
    Running,
    /// Finished on its own.
    Done,
    /// Stopped by the person.
    Cancelled,
}

/// Progress of the current or last scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanStatus {
    /// Current phase.
    pub phase: ScanPhase,
    /// Folder being scanned.
    pub root: String,
    /// Files hashed so far.
    pub files_done: u64,
    /// Files found so far, if the walk has counted them.
    pub files_total: Option<u64>,
    /// Path being hashed now.
    pub current: String,
}

impl ScanStatus {
    /// Fraction done between 0 and 1, or `None` when the total is unknown.
    ///
    /// ```
    /// use glorfindel_tui::model::{ScanPhase, ScanStatus};
    /// let s = ScanStatus { phase: ScanPhase::Running, root: "/".into(),
    ///     files_done: 5, files_total: Some(10), current: String::new() };
    /// assert_eq!(s.ratio(), Some(0.5));
    /// ```
    pub fn ratio(&self) -> Option<f64> {
        let total = self.files_total?;
        if total == 0 {
            return None;
        }
        Some((self.files_done as f64 / total as f64).min(1.0))
    }
}

/// VirusTotal allowance. Only the leader spends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    /// Lookups used today.
    pub day_used: u32,
    /// Lookups allowed today.
    pub day_limit: u32,
    /// Lookups allowed per minute.
    pub minute_limit: u32,
}

impl Quota {
    /// Lookups left today.
    ///
    /// ```
    /// use glorfindel_tui::model::Quota;
    /// let q = Quota { day_used: 501, day_limit: 500, minute_limit: 4 };
    /// assert_eq!(q.day_left(), 0);
    /// ```
    pub fn day_left(self) -> u32 {
        self.day_limit.saturating_sub(self.day_used)
    }
}

/// One computer in the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Host name.
    pub name: String,
    /// True for the elected leader.
    pub leader: bool,
    /// False when heartbeats stopped.
    pub online: bool,
    /// Seconds since boot; the longest uptime leads.
    pub uptime_secs: u64,
    /// Files this computer has hashed.
    pub files_hashed: u64,
}

/// Something the person should do after a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfterAction {
    /// Stable key, so a tick survives a refresh.
    pub id: &'static str,
    /// What to do.
    pub text: String,
}

/// Builds the after-action list from the verdicts.
///
/// ```
/// use glorfindel_tui::model::{after_actions, ScanPhase};
/// assert!(after_actions(&[], ScanPhase::Idle).is_empty());
/// assert_eq!(after_actions(&[], ScanPhase::Cancelled)[0].id, "rescan");
/// ```
pub fn after_actions(files: &[FileRecord], phase: ScanPhase) -> Vec<AfterAction> {
    let count = |v| files.iter().filter(|f| f.verdict == v).count();
    let mut out = Vec::new();
    let mut add = |id, n: usize, text: &str| {
        if n > 0 {
            out.push(AfterAction {
                id,
                text: text.replace("{n}", &n.to_string()),
            });
        }
    };
    let bad = count(Verdict::Malicious);
    add(
        "isolate",
        bad,
        "Disconnect affected computers from the network ({n} malicious file(s))",
    );
    add(
        "remove",
        bad,
        "Quarantine or remove the {n} malicious file(s); do not open them",
    );
    add(
        "rotate",
        bad,
        "Change passwords used on affected computers, from a different computer",
    );
    add(
        "review",
        count(Verdict::Suspicious),
        "Review {n} suspicious file(s) before running them",
    );
    add(
        "unknown",
        count(Verdict::NotFound),
        "Check where {n} unknown file(s) came from; unknown is not safe",
    );
    add(
        "pending",
        count(Verdict::Pending),
        "Come back for {n} pending lookup(s) once quota resets",
    );
    add(
        "errors",
        count(Verdict::Error),
        "Retry {n} failed lookup(s)",
    );
    add(
        "rescan",
        usize::from(phase == ScanPhase::Cancelled),
        "Rescan: the last scan was cancelled and is incomplete",
    );
    out
}
