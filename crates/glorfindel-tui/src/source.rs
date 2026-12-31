//! Where the screens get their data.
//!
//! 2026-12-31 Claude (for alvonellos): the interface only knows [`DataSource`]. The
//! API thread's client will implement it; until then [`SampleSource`] does.
//! Every method must return quickly, because it is called from the draw loop.
//! A network-backed source should refresh on its own thread and hand back its
//! latest copy.

use crate::model::{FileRecord, Node, Quota, ScanPhase, ScanStatus, Verdict};

/// Data and commands behind the screens.
pub trait DataSource {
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
    fn quota(&self) -> Quota;
    /// Computers in the group.
    fn nodes(&self) -> &[Node];
    /// Files whose path or hash contains `query`, at most `limit`.
    fn search(&self, query: &str, limit: usize) -> Vec<FileRecord>;
    /// Starts scanning `root`.
    fn start_scan(&mut self, root: &str) -> Result<(), String>;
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
                KnownGood,
                None,
                "NSRL",
                "atlas",
            ),
            sample(
                "C:\\Users\\user\\Downloads\\invoice_2026.pdf.exe",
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
                "C:\\Users\\user\\AppData\\Roaming\\updater\\svchost.exe",
                4,
                Suspicious,
                Some((6, 70)),
                "VirusTotal",
                "boreas",
            ),
            sample(
                "C:\\Users\\user\\Desktop\\holiday\u{202E}gpj.scr",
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
                "C:\\Users\\user\\Downloads\\driver_setup.msi",
                7,
                Pending,
                None,
                "queued",
                "atlas",
            ),
            sample(
                "C:\\Users\\user\\.ssh\\deploy.sh",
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
            leader,
            online,
            uptime_secs,
            files_hashed,
        };
        SampleSource {
            scan: ScanStatus {
                phase: ScanPhase::Idle,
                root: String::new(),
                files_done: 0,
                files_total: None,
                current: String::new(),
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

    fn quota(&self) -> Quota {
        self.quota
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
        if self.scan.phase == ScanPhase::Running {
            return Err("A scan is already running".to_string());
        }
        self.begin(root.trim());
        Ok(())
    }

    fn cancel_scan(&mut self) -> Result<(), String> {
        if self.scan.phase != ScanPhase::Running {
            return Err("No scan is running".to_string());
        }
        self.scan.phase = ScanPhase::Cancelled;
        self.scan.current.clear();
        Ok(())
    }
}
