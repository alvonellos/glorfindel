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
    /// One of these computers had it before. That does not make it safe.
    SeenBefore,
    /// Published software, which includes hacking tools. Not proof of safety.
    KnownSoftware,
    /// Sources know the hash and report nothing.
    NoDetections,
    /// On a known-good list such as NSRL.
    KnownGood,
}

impl Verdict {
    /// Which of the three status words applies. Only files that were checked
    /// with nothing reported, or are trusted, count as clean: never unknown or
    /// merely seen before.
    ///
    /// ```
    /// use glorfindel_tui::model::{Triage, Verdict};
    /// assert_eq!(Verdict::NotFound.triage(), Triage::Questionable);
    /// assert_eq!(Verdict::SeenBefore.triage(), Triage::Questionable);
    /// ```
    pub fn triage(self) -> Triage {
        match self {
            Verdict::Malicious => Triage::Dirty,
            Verdict::NoDetections | Verdict::KnownGood => Triage::NoDetections,
            _ => Triage::Questionable,
        }
    }

    /// One plain line for the help screen.
    pub fn meaning(self) -> &'static str {
        match self {
            Verdict::Malicious => "identified as malware",
            Verdict::Suspicious => "some warning signs; treat with care",
            Verdict::Error => "the check failed, so nothing is known",
            Verdict::NotFound => "no source has seen it; not proof it is safe",
            Verdict::Pending => "waiting to be checked",
            Verdict::NotChecked => "deliberately not checked",
            Verdict::SeenBefore => "one of your computers had it; not proof it is safe",
            Verdict::KnownSoftware => "published software, which includes hacking tools",
            Verdict::NoDetections => "checked, nothing reported; not proof it is safe",
            Verdict::KnownGood => "on a trusted list",
        }
    }

    /// All verdicts, worst first.
    pub const ALL: [Verdict; 10] = [
        Verdict::Malicious,
        Verdict::Suspicious,
        Verdict::Error,
        Verdict::NotFound,
        Verdict::Pending,
        Verdict::NotChecked,
        Verdict::SeenBefore,
        Verdict::KnownSoftware,
        Verdict::NoDetections,
        Verdict::KnownGood,
    ];

    /// Text label. Colour is never the only signal.
    ///
    /// ```
    /// use glorfindel_tui::model::Verdict;
    /// assert_eq!(Verdict::NotFound.label(), "UNKNOWN");
    /// assert!(Verdict::ALL.iter().all(|v| !v.label().contains("CLEAN")));
    /// ```
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Malicious => "MALICIOUS",
            Verdict::Suspicious => "SUSPICIOUS",
            Verdict::Error => "ERROR",
            Verdict::NotFound => "UNKNOWN",
            Verdict::Pending => "WAITING",
            Verdict::NotChecked => "SKIPPED",
            Verdict::SeenBefore => "SEEN BEFORE",
            Verdict::KnownSoftware => "KNOWN SOFTWARE",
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
    /// Dates and history, where the source knows them.
    pub history: History,
}

/// Dates and sighting history. Every field is optional because an unknown
/// value must show as unknown, never as zero.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct History {
    /// Created, seconds since 1970 UTC.
    pub created: Option<u64>,
    /// Last opened, seconds since 1970 UTC.
    pub accessed: Option<u64>,
    /// Last changed, seconds since 1970 UTC.
    pub modified: Option<u64>,
    /// Times this contents was seen.
    pub seen: Option<u32>,
    /// Computers that have seen it.
    pub nodes_seen: Option<u32>,
    /// Last sighting, seconds since 1970 UTC.
    pub last_seen: Option<u64>,
    /// Names virus scanners use for it.
    pub names: Vec<String>,
}

/// The three words a person sorts files by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Triage {
    /// Malware.
    Dirty,
    /// Anything not settled either way.
    Questionable,
    /// Checked with nothing reported, or on a trusted list. Not called "clean":
    /// new malware has no detections either.
    NoDetections,
}

impl Triage {
    /// Text shown in the status column.
    pub fn label(self) -> &'static str {
        match self {
            Triage::Dirty => "DIRTY",
            Triage::Questionable => "QUESTIONABLE",
            Triage::NoDetections => "NO DETECTIONS",
        }
    }
}

/// `YYYY-MM-DD` in UTC, or `-` when unknown.
///
/// ```
/// use glorfindel_tui::model::date;
/// assert_eq!(date(Some(0)), "1970-01-01");
/// assert_eq!(date(Some(951_782_400)), "2000-02-29");
/// assert_eq!(date(None), "-");
/// ```
pub fn date(secs: Option<u64>) -> String {
    let Some(secs) = secs else {
        return "-".to_string();
    };
    // Days to calendar date, counting years from March so leap days come last.
    let z = secs / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Where a scan is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPhase {
    /// Nothing started yet.
    Idle,
    /// Walking and hashing.
    Running,
    /// Held until resumed.
    Paused,
    /// Finished on its own.
    Done,
    /// Stopped by the person.
    Cancelled,
    /// Stopped by an error.
    Failed,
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
    /// Files the scanner flagged, when it reports a number of its own.
    pub flagged: u64,
}

impl ScanStatus {
    /// Fraction done between 0 and 1, or `None` when the total is unknown.
    ///
    /// ```
    /// use glorfindel_tui::model::{ScanPhase, ScanStatus};
    /// let s = ScanStatus { phase: ScanPhase::Running, root: "/".into(),
    ///     files_done: 5, files_total: Some(10), current: String::new(), flagged: 0 };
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
    /// True for the computer this program runs on.
    pub you: bool,
    /// True for the elected leader.
    pub leader: bool,
    /// False when heartbeats stopped.
    pub online: bool,
    /// Seconds since boot; the longest uptime leads.
    pub uptime_secs: u64,
    /// Files this computer has hashed, when reported.
    pub files_hashed: Option<u64>,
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
    let mut hit: Vec<String> = files
        .iter()
        .filter(|f| f.verdict == Verdict::Malicious)
        .map(|f| f.node.clone())
        .collect();
    hit.sort();
    hit.dedup();
    hit.retain(|n| !n.is_empty() && n != "local");
    let who = if hit.is_empty() {
        "this computer".to_string()
    } else {
        hit.join(", ")
    };
    add(
        "isolate",
        bad,
        &format!("Disconnect {who} from the network ({{n}} malicious file(s))"),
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
    let incomplete = matches!(phase, ScanPhase::Cancelled | ScanPhase::Failed);
    add(
        "rescan",
        usize::from(incomplete),
        "Rescan: the last scan stopped early and is incomplete",
    );
    out
}
