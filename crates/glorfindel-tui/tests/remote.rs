//! The interface against a real API server on a loopback port.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use glorfindel_api::{
    Backend, FileRecord, MemoryBackend, Quota, SourceOpinion, Token, Verdict as Api, http,
};
use glorfindel_tui::app::App;
use glorfindel_tui::model::{ScanPhase, Verdict};
use glorfindel_tui::remote::{ApiSource, verdict};
use glorfindel_tui::source::DataSource;
use ratatui::crossterm::event::KeyCode;

struct Server {
    // Dropping the runtime stops the server.
    _runtime: tokio::runtime::Runtime,
    backend: Arc<MemoryBackend>,
    addr: SocketAddr,
    token: Token,
}

fn server() -> Server {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let backend = Arc::new(MemoryBackend::new());
    let token = Token::generate().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    runtime.spawn(http::serve(listener, backend.clone(), token.clone()));
    Server {
        _runtime: runtime,
        backend,
        addr,
        token,
    }
}

/// Ticks until `done` is true, so no test depends on timing.
fn until(app: &mut App<ApiSource>, what: &str, done: impl Fn(&App<ApiSource>) -> bool) {
    let start = Instant::now();
    while !done(app) {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "timed out: {what}\n{}",
            screen(app)
        );
        std::thread::sleep(Duration::from_millis(20));
        app.tick();
    }
}

/// Opens the scan prompt and empties the folder it suggests.
fn open_prompt(app: &mut App<ApiSource>) {
    keys(app, "s");
    for _ in 0..app.input.len() {
        press(app, KeyCode::Backspace);
    }
}

fn connected(s: &Server) -> App<ApiSource> {
    let mut app = App::new(ApiSource::connect(s.addr, s.token.clone()).unwrap());
    until(&mut app, "connect", |a| a.source.name() == "LIVE");
    app
}

fn found(path: &str, v: Api) -> FileRecord {
    FileRecord {
        path: path.into(),
        sha256: Some("cd".repeat(32)),
        sha1: None,
        md5: None,
        ssdeep: None,
        mime: Some("application/x-msdownload".into()),
        verdict: v,
        sources: vec![SourceOpinion {
            source: "virustotal".into(),
            verdict: v,
            detail: "60 of 72 engines".into(),
        }],
        node: "local".into(),
        ..FileRecord::default()
    }
}

#[test]
fn scan_is_started_followed_and_finished_through_the_api() {
    let s = server();
    let mut app = connected(&s);
    open_prompt(&mut app);
    keys(&mut app, "C:\\Users");
    press(&mut app, KeyCode::Enter);
    until(&mut app, "running", |a| {
        a.source.scan().phase == ScanPhase::Running
    });
    assert_eq!(app.source.scan().root, "C:\\Users");

    let id = s._runtime.block_on(s.backend.list_scans()).unwrap()[0].id;
    s.backend
        .add_file(id, found("C:\\Users\\evil.exe", Api::KnownBad))
        .unwrap();
    s.backend
        .add_file(id, found("C:\\Users\\fine.txt", Api::NoDetections))
        .unwrap();
    s.backend.finish(id).unwrap();
    until(&mut app, "finish", |a| {
        a.source.scan().phase == ScanPhase::Done
    });
    assert!(screen(&mut app).contains("2 of 2 files"));

    keys(&mut app, "2");
    let out = screen(&mut app);
    assert!(
        out.contains("flagged only") && out.contains("evil.exe") && !out.contains("fine.txt"),
        "{out}"
    );
    press(&mut app, KeyCode::Enter);
    assert!(screen(&mut app).contains("virustotal: 60 of 72 engines"));
    press(&mut app, KeyCode::Esc);

    keys(&mut app, "/fine");
    until(&mut app, "search", |a| a.hits().len() == 1);
    assert_eq!(app.hits()[0].verdict, Verdict::NoDetections);
}

#[test]
fn unlisted_verdicts_are_shown_as_dashes_not_zeros() {
    let s = server();
    let mut app = connected(&s);
    keys(&mut app, "s");
    press(&mut app, KeyCode::Enter);
    until(&mut app, "running", |a| {
        a.source.scan().phase == ScanPhase::Running
    });
    let out = screen(&mut app);
    let row = out.lines().find(|l| l.contains("DIRTY ")).unwrap();
    assert!(row.contains("NO DETECTIONS -"), "{row}");
}

#[test]
fn cancel_reaches_the_server() {
    let s = server();
    let mut app = connected(&s);
    open_prompt(&mut app);
    keys(&mut app, "/tmp");
    press(&mut app, KeyCode::Enter);
    until(&mut app, "running", |a| {
        a.source.scan().phase == ScanPhase::Running
    });
    keys(&mut app, "xy");
    until(&mut app, "cancelled", |a| {
        a.source.scan().phase == ScanPhase::Cancelled
    });
}

#[test]
fn quota_and_computers_come_from_the_server() {
    let s = server();
    s.backend.set_quotas(vec![Quota {
        source: "virustotal".into(),
        used_today: 20,
        used_last_minute: 1,
        daily_limit: Some(500),
        per_minute_limit: Some(4),
    }]);
    let mut app = connected(&s);
    assert!(screen(&mut app).contains("480 of 500"));
    keys(&mut app, "4");
    let out = screen(&mut app);
    assert!(out.contains("SERVER") && out.contains("- files"), "{out}");
}

#[test]
fn a_wrong_token_never_looks_connected_or_clean() {
    let s = server();
    let mut app = App::new(ApiSource::connect(s.addr, Token::generate().unwrap()).unwrap());
    until(&mut app, "refusal", |a| {
        a.source
            .files_note()
            .is_some_and(|n| n != "not connected yet")
    });
    assert!(screen(&mut app).contains("NOT CONNECTED"));
    keys(&mut app, "5");
    assert!(screen(&mut app).contains("Cannot list findings"));
    open_prompt(&mut app);
    keys(&mut app, "/tmp");
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.message, "Not connected to the scanner");
}

#[test]
fn losing_the_server_is_noticed() {
    let s = server();
    let mut app = connected(&s);
    drop(s);
    until(&mut app, "disconnect", |a| {
        a.source.name() == "NOT CONNECTED"
    });
    assert!(app.source.files_note().is_some());
}

#[test]
fn no_api_verdict_is_shown_as_known_good() {
    for v in [
        Api::KnownSoftware,
        Api::NoDetections,
        Api::KnownBad,
        Api::Suspicious,
        Api::Unknown,
        Api::Pending,
        Api::SeenBefore,
    ] {
        for asked in [true, false] {
            assert_ne!(verdict(v, asked), Verdict::KnownGood);
        }
    }
}

#[test]
fn a_connected_idle_scanner_welcomes_the_person() {
    let s = server();
    let mut app = connected(&s);
    let out = screen(&mut app);
    assert!(
        out.contains("Press s to start.") && out.contains("never uploaded"),
        "{out}"
    );
}

// The two tests below: 2026-12-31, Claude, from the code review of pull request 6.

#[test]
fn a_scan_can_be_paused_continued_and_cancelled_while_paused() {
    let s = server();
    let mut app = connected(&s);
    assert!(app.source.toggle_pause().is_err(), "nothing to pause yet");
    open_prompt(&mut app);
    keys(&mut app, "/tmp");
    press(&mut app, KeyCode::Enter);
    let phase = |wanted: ScanPhase| move |a: &App<ApiSource>| a.source.scan().phase == wanted;
    until(&mut app, "running", phase(ScanPhase::Running));
    assert_eq!(app.source.toggle_pause(), Ok(true));
    until(&mut app, "paused", phase(ScanPhase::Paused));
    assert_eq!(app.source.toggle_pause(), Ok(false));
    until(&mut app, "running again", phase(ScanPhase::Running));
    assert_eq!(app.source.toggle_pause(), Ok(true));
    until(&mut app, "paused again", phase(ScanPhase::Paused));
    app.source.cancel_scan().unwrap();
    until(&mut app, "cancelled", phase(ScanPhase::Cancelled));
}

#[test]
fn what_the_server_recorded_about_a_file_is_shown() {
    let s = server();
    let mut app = connected(&s);
    open_prompt(&mut app);
    keys(&mut app, "/x");
    press(&mut app, KeyCode::Enter);
    until(&mut app, "running", |a| {
        a.source.scan().phase == ScanPhase::Running
    });
    let id = s._runtime.block_on(s.backend.list_scans()).unwrap()[0].id;
    // A real file, so that its dates on this computer could be read too.
    let here = std::env::current_exe().unwrap();
    let record = FileRecord {
        modified: Some(1_000),
        seen: 3,
        nodes_seen: Some(2),
        last_seen: Some(2_000),
        virus_names: vec!["Test.Harmless".into()],
        ..found(&here.to_string_lossy(), Api::KnownBad)
    };
    s.backend.add_file(id, record).unwrap();
    until(&mut app, "listed", |a| !a.source.files().is_empty());
    let history = &app.source.files()[0].history;
    assert_eq!(history.modified, Some(1_000), "as judged, not as it is now");
    assert_eq!((history.seen, history.nodes_seen), (Some(3), Some(2)));
    assert_eq!(history.last_seen, Some(2_000));
    assert_eq!(history.names, ["Test.Harmless"]);
}
