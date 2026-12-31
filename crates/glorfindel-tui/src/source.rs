//! Where the screens get their data.
//!
//! 2026-12-31 Claude (for alvonellos): the interface only knows [`DataSource`]. The
//! API thread's client will implement it; until then [`SampleSource`] does.
//! Every method must return quickly, because it is called from the draw loop.
//! A network-backed source should refresh on its own thread and hand back its
//! latest copy.

use crate::model::{FileRecord, History, Node, Quota, ScanPhase, ScanStatus, Verdict};

/// Data and commands behind the screens.
pub trait DataSource {
    /// False while the data cannot be reached.
    fn connected(&self) -> bool {
        true
    }
    /// Why the file list is missing or cannot be trusted, if it is.
    fn files_note(&self) -> Option<&str> {
        None
    }
    /// True when [`DataSource::files`] holds only flagged files.
    fn only_flagged(&self) -> bool {
        false
    }
    /// A command that failed after it was accepted, reported once.
    fn take_error(&mut self) -> Option<String> {
        None
    }
    /// Short name shown in the header, so sample data is never mistaken for real.
    fn name(&self) -> &str;
    /// Advances or refreshes. Called about four times a second.
    fn tick(&mut self);
    /// Current scan.
    fn scan(&self) -> &ScanStatus;
    /// Files with a verdict so far.
    fn files(&self) -> &[FileRecord];
    /// Changes whenever [`DataSource::files`] changes.
    fn revision(&self) -> u64;
    /// VirusTotal allowance.
    fn quota(&self) -> Option<Quota>;
    /// Computers in the group.
    fn nodes(&self) -> &[Node];
    /// Files whose path or hash contains `query`, at most `limit`.
    fn search(&self, query: &str, limit: usize) -> Vec<FileRecord>;
    /// Starts scanning `root`.
    fn start_scan(&mut self, root: &str) -> Result<(), String>;
    /// Pauses a running scan or resumes a paused one. Returns true when the
    /// scan is now paused.
    fn toggle_pause(&mut self) -> Result<bool, String> {
        Err("The scanner cannot pause yet".to_string())
    }
    /// Stops the running scan.
    fn cancel_scan(&mut self) -> Result<(), String>;
}

/// Built-in demonstration data. Nothing is read from disk or sent anywhere.
#[derive(Debug, Clone)]
pub struct SampleSource {
    scan: ScanStatus,
    all: Vec<FileRecord>,
    shown: usize,
    revision: u64,
    quota: Quota,
    nodes: Vec<Node>,
}

/// Builds one sample record.
fn sample(
    path: &str,
    seed: u8,
    verdict: Verdict,
    det: Option<(u32, u32)>,
    source: &str,
    node: &str,
) -> FileRecord {
    FileRecord {
        path: path.to_string(),
        sha256: format!("{seed:02x}").repeat(32),
        mime: "application/vnd.microsoft.portable-executable".to_string(),
        verdict,
        detections: det,
        source: source.to_string(),
        node: node.to_string(),
        history: History {
            created: Some(1_790_000_000 + u64::from(seed) * 86_400),
            accessed: Some(1_798_000_000),
            modified: Some(1_795_000_000 + u64::from(seed) * 3_600),
            seen: Some(u32::from(seed)),
            nodes_seen: Some(1 + u32::from(seed % 3)),
            last_seen: Some(1_798_700_000),
            names: if verdict == Verdict::Malicious {
                vec!["Trojan.GenericKD".to_string()]
            } else {
                Vec::new()
            },
        },
    }
}

impl SampleSource {
    /// Sample data with no scan started.
    ///
    /// ```
    /// use glorfindel_tui::source::{DataSource, SampleSource};
    /// let mut s = SampleSource::new();
    /// assert!(s.files().is_empty());
    /// s.start_scan("C:\\").unwrap();
    /// s.tick();
    /// assert_eq!(s.files().len(), 1);
    /// ```
    pub fn new() -> Self {
        use Verdict::*;
        let all = vec![
            sample(
                "C:\\Windows\\System32\\notepad.exe",
                1,
                KnownSoftware,
                None,
                "NSRL",
                "atlas",
            ),
            sample(
                "C:\\Users\\sam\\Downloads\\invoice_2026.pdf.exe",
                2,
                Malicious,
                Some((58, 72)),
                "VirusTotal",
                "atlas",
            ),
            sample(
                "C:\\Program Files\\7-Zip\\7z.exe",
                3,
                NoDetections,
                Some((0, 71)),
                "VirusTotal",
                "atlas",
            ),
            sample(
                "C:\\Users\\sam\\AppData\\Roaming\\updater\\svchost.exe",
                4,
                Suspicious,
                Some((6, 70)),
                "VirusTotal",
                "boreas",
            ),
            sample(
                "C:\\Users\\sam\\Desktop\\holiday\u{202E}gpj.scr",
                5,
                Malicious,
                None,
                "MalwareBazaar",
                "atlas",
            ),
            sample(
                "C:\\Tools\\homebrew-script.ps1",
                6,
                NotFound,
                None,
                "all sources",
                "cirdan",
            ),
            sample(
                "C:\\Users\\sam\\Downloads\\driver_setup.msi",
                7,
                Pending,
                None,
                "queued",
                "atlas",
            ),
            sample(
                "C:\\Users\\sam\\.ssh\\deploy.sh",
                8,
                NotChecked,
                None,
                "secrets policy",
                "atlas",
            ),
            sample(
                "C:\\Temp\\locked.dll",
                9,
                Error,
                None,
                "file in use",
                "boreas",
            ),
        ];
        let node = |name: &str, leader, online, uptime_secs, files_hashed| Node {
            name: name.to_string(),
            you: name == "atlas",
            leader,
            online,
            uptime_secs,
            files_hashed: Some(files_hashed),
        };
        SampleSource {
            scan: ScanStatus {
                phase: ScanPhase::Idle,
                root: String::new(),
                files_done: 0,
                files_total: None,
                current: String::new(),
                flagged: 0,
            },
            all,
            shown: 0,
            revision: 0,
            quota: Quota {
                day_used: 112,
                day_limit: 500,
                minute_limit: 4,
            },
            nodes: vec![
                node("atlas", true, true, 1_238_400, 48_211),
                node("boreas", false, true, 402_300, 31_904),
                node("cirdan", false, true, 86_520, 12_077),
                node("durin", false, false, 0, 0),
                node("elros", false, true, 3_720, 940),
            ],
        }
    }

    /// Runs a scan to the end, for tests and screenshots.
    pub fn finished() -> Self {
        let mut s = Self::new();
        s.begin("C:\\");
        while s.scan.phase == ScanPhase::Running {
            s.tick();
        }
        s
    }

    fn begin(&mut self, root: &str) {
        self.shown = 0;
        self.revision += 1;
        self.scan = ScanStatus {
            phase: ScanPhase::Running,
            root: root.to_string(),
            files_done: 0,
            files_total: Some(self.all.len() as u64),
            current: String::new(),
            flagged: 0,
        };
    }
}

impl Default for SampleSource {
    fn default() -> Self {
        Self::new()
    }
}

impl DataSource for SampleSource {
    fn name(&self) -> &str {
        "SAMPLE DATA"
    }

    fn tick(&mut self) {
        if self.scan.phase != ScanPhase::Running {
            return;
        }
        if self.shown < self.all.len() {
            self.scan.current = self.all[self.shown].path.clone();
            self.shown += 1;
            self.scan.files_done = self.shown as u64;
            self.revision += 1;
        }
        if self.shown == self.all.len() {
            self.scan.phase = ScanPhase::Done;
            self.scan.current.clear();
        }
    }

    fn scan(&self) -> &ScanStatus {
        &self.scan
    }

    fn files(&self) -> &[FileRecord] {
        &self.all[..self.shown]
    }

    fn revision(&self) -> u64 {
        self.revision
    }

    fn quota(&self) -> Option<Quota> {
        Some(self.quota)
    }

    fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    fn search(&self, query: &str, limit: usize) -> Vec<FileRecord> {
        let q = query.to_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        self.files()
            .iter()
            .filter(|f| f.path.to_lowercase().contains(&q) || f.sha256.contains(&q))
            .take(limit)
            .cloned()
            .collect()
    }

    fn start_scan(&mut self, root: &str) -> Result<(), String> {
        if root.trim().is_empty() {
            return Err("Type a folder to scan".to_string());
        }
        if matches!(self.scan.phase, ScanPhase::Running | ScanPhase::Paused) {
            return Err("A scan is already running".to_string());
        }
        self.begin(root.trim());
        Ok(())
    }

    fn toggle_pause(&mut self) -> Result<bool, String> {
        self.scan.phase = match self.scan.phase {
            ScanPhase::Running => ScanPhase::Paused,
            ScanPhase::Paused => ScanPhase::Running,
            _ => return Err("No scan is running".to_string()),
        };
        Ok(self.scan.phase == ScanPhase::Paused)
    }

    fn cancel_scan(&mut self) -> Result<(), String> {
        if !matches!(self.scan.phase, ScanPhase::Running | ScanPhase::Paused) {
            return Err("No scan is running".to_string());
        }
        self.scan.phase = ScanPhase::Cancelled;
        self.scan.current.clear();
        Ok(())
    }
}
