//! Shared helpers: drive the interface with key events, read back the screen.
#![allow(dead_code)]

use glorfindel_tui::app::App;
use glorfindel_tui::model::{FileRecord, Node, Quota, ScanPhase, ScanStatus, Verdict};
use glorfindel_tui::source::{DataSource, SampleSource};
use glorfindel_tui::ui;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

pub fn press<S: DataSource>(app: &mut App<S>, code: KeyCode) {
    app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
}

pub fn keys<S: DataSource>(app: &mut App<S>, text: &str) {
    for c in text.chars() {
        press(app, KeyCode::Char(c));
    }
}

pub fn screen<S: DataSource>(app: &mut App<S>) -> String {
    ui::render_to_string(app, 100, 30)
}

pub fn done_app() -> App<SampleSource> {
    App::new(SampleSource::finished())
}

/// A source the tests fill however they like.
pub struct Stub {
    pub scan: ScanStatus,
    pub files: Vec<FileRecord>,
    pub nodes: Vec<Node>,
    pub rev: u64,
    pub fail: Option<String>,
}

impl Stub {
    pub fn new(files: Vec<FileRecord>) -> Self {
        Stub {
            scan: ScanStatus {
                phase: ScanPhase::Done,
                root: "/".into(),
                files_done: files.len() as u64,
                files_total: None,
                current: String::new(),
                flagged: 0,
            },
            files,
            nodes: Vec::new(),
            rev: 1,
            fail: None,
        }
    }
}

pub fn record(path: &str, verdict: Verdict) -> FileRecord {
    FileRecord {
        path: path.into(),
        sha256: "ab".repeat(32),
        mime: "text/plain".into(),
        verdict,
        detections: None,
        source: "stub".into(),
        node: "n1".into(),
        history: Default::default(),
    }
}

impl DataSource for Stub {
    fn name(&self) -> &str {
        "STUB"
    }
    fn tick(&mut self) {}
    fn scan(&self) -> &ScanStatus {
        &self.scan
    }
    fn files(&self) -> &[FileRecord] {
        &self.files
    }
    fn revision(&self) -> u64 {
        self.rev
    }
    fn quota(&self) -> Option<Quota> {
        Some(Quota {
            day_used: 0,
            day_limit: 500,
            minute_limit: 4,
        })
    }
    fn nodes(&self) -> &[Node] {
        &self.nodes
    }
    fn search(&self, query: &str, limit: usize) -> Vec<FileRecord> {
        self.files
            .iter()
            .filter(|f| !query.is_empty() && f.path.contains(query))
            .take(limit)
            .cloned()
            .collect()
    }
    fn start_scan(&mut self, _root: &str) -> Result<(), String> {
        self.fail.clone().map_or(Ok(()), Err)
    }
    fn cancel_scan(&mut self) -> Result<(), String> {
        self.fail.clone().map_or(Ok(()), Err)
    }
}
