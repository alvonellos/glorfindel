//! The dashboard alvonellos asked for: three panels, no pop-ups, ticks that are
//! saved, pause, and a pretend server.

mod common;

use common::*;
use glorfindel_tui::app::{App, Mode};
use glorfindel_tui::mock::MockServer;
use glorfindel_tui::model::{ScanPhase, Triage, Verdict, date};
use glorfindel_tui::remote::ApiSource;
use glorfindel_tui::source::{DataSource, SampleSource};
use glorfindel_tui::stats::{Monitor, SysMonitor, SystemStats};
use glorfindel_tui::ticks::{DbTicks, MemoryTicks, Ticks};
use glorfindel_tui::ui;
use ratatui::crossterm::event::KeyCode;

/// A monitor with fixed readings.
struct Fixed(SystemStats);

impl Monitor for Fixed {
    fn sample(&mut self) -> Option<SystemStats> {
        Some(self.0)
    }
}

fn reading() -> SystemStats {
    SystemStats {
        cpu_percent: 95.0,
        mem_used: 8 << 30,
        mem_total: 16 << 30,
        disk_used: 0,
        disk_total: 0,
        uptime_secs: 90_060,
        received_per_sec: 2_048,
        sent_per_sec: 10,
    }
}

#[test]
fn three_panels_fill_the_screen() {
    let mut app = done_app();
    let out = screen(&mut app);
    let lines: Vec<&str> = out.lines().collect();
    let top = lines.iter().position(|l| l.contains("This computer"));
    assert!(lines[top.unwrap()].contains("Network"), "{out}");
    let below = lines.iter().position(|l| l.contains("Scanned"));
    assert!(below > top, "{out}");
}

#[test]
fn readings_reach_the_top_panels() {
    let mut app = done_app();
    assert!(screen(&mut app).contains("Reading this computer"));
    app.monitor = Some(Box::new(Fixed(reading())));
    app.tick();
    let out = screen(&mut app);
    for want in [
        "95%",
        "8.0 GB of 16.0 GB",
        "1d 1h 1m",
        "Down 2.0 KB/s",
        "Up 10 B/s",
        "Multicast -",
        "Broadcast -",
        "SNMP -",
    ] {
        assert!(out.contains(want), "{want}\n{out}");
    }
}

#[test]
fn narrow_terminals_stack_the_top_panels() {
    let mut app = done_app();
    let out = ui::render_to_string(&mut app, 70, 30);
    let both = |l: &str| l.contains("This computer") && l.contains("Network");
    assert!(!out.lines().any(both), "{out}");
    assert!(out.contains("Network"));
}

#[test]
fn the_real_monitor_reads_once_a_second() {
    let mut monitor = SysMonitor::new();
    let first = monitor.sample().expect("first reading");
    assert!(first.mem_used <= first.mem_total);
    assert!(first.disk_used <= first.disk_total);
    assert!(monitor.sample().is_none(), "too soon");
}

#[test]
fn details_and_questions_stay_inside_the_page() {
    let mut app = done_app();
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode, Mode::Detail);
    let out = screen(&mut app);
    assert!(
        out.contains("This computer") && out.contains("SHA-256"),
        "{out}"
    );
    press(&mut app, KeyCode::Esc);
    keys(&mut app, "?");
    assert!(screen(&mut app).contains("pause or carry on"));
}

#[test]
fn space_ticks_from_the_table_and_from_details() {
    let mut app = done_app();
    keys(&mut app, " ");
    assert!(screen(&mut app).contains("[x]"));
    press(&mut app, KeyCode::Enter);
    keys(&mut app, " ");
    assert_eq!(app.message, "Mark removed");
    press(&mut app, KeyCode::Esc);
    assert!(!screen(&mut app).contains("[x]"));
}

#[test]
fn only_flagged_files_can_be_ticked() {
    let mut ticks = MemoryTicks::default();
    let fine = record("/fine", Verdict::KnownGood);
    assert!(ticks.toggle_file(&fine).is_err());
    assert!(!ticks.marked(&fine));
}

#[test]
fn ticks_survive_a_restart() {
    let dir = tempfile::tempdir().expect("temp dir");
    let db = dir.path().join("remediation.sqlite");
    let bad = record("/bad", Verdict::Malicious);
    let mut first = DbTicks::open(&db).expect("open");
    let before = first.marked(&bad);
    let after = first.toggle_file(&bad).expect("tick");
    assert_ne!(before, after);
    first.toggle_done("isolate").expect("done");
    drop(first);
    let again = DbTicks::open(&db).expect("reopen");
    assert_eq!(again.marked(&bad), after);
    assert!(again.done("isolate"));
}

#[test]
fn pausing_stops_progress_until_resumed() {
    let mut app = App::new(SampleSource::new());
    app.source.start_scan("/").expect("start");
    app.tick();
    keys(&mut app, "p");
    assert_eq!(app.source.scan().phase, ScanPhase::Paused);
    let done = app.source.scan().files_done;
    app.tick();
    assert_eq!(app.source.scan().files_done, done);
    assert!(screen(&mut app).contains("PAUSED"));
    keys(&mut app, "p");
    app.tick();
    assert!(app.source.scan().files_done > done);
}

#[test]
fn filters_go_both_ways_and_escape_clears_them() {
    let mut app = done_app();
    keys(&mut app, "F");
    assert_eq!(app.filter, Verdict::ALL.last().copied());
    assert!(screen(&mut app).contains("Esc shows all"));
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.filter, None);
}

#[test]
fn only_a_source_with_nothing_to_report_is_clean() {
    for verdict in Verdict::ALL {
        let expected = match verdict {
            Verdict::Malicious => Triage::Dirty,
            Verdict::NoDetections | Verdict::KnownGood => Triage::NoDetections,
            _ => Triage::Questionable,
        };
        assert_eq!(verdict.triage(), expected, "{}", verdict.label());
    }
}

#[test]
fn dates_are_written_year_month_day() {
    assert_eq!(date(None), "-");
    assert_eq!(date(Some(0)), "1970-01-01");
    assert_eq!(date(Some(951_782_400)), "2000-02-29");
    assert_eq!(ui::bytes(0), "0 B");
}

#[test]
fn the_pretend_server_answers_like_the_real_one() {
    let server = MockServer::start().expect("mock");
    let source = ApiSource::connect(server.addr, server.token.clone()).expect("connect");
    let mut app = App::new(source);
    for _ in 0..100 {
        app.tick();
        if !app.source.files().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = screen(&mut app);
    assert!(
        out.contains("invoice.pdf.exe") && out.contains("LIVE"),
        "{out}"
    );
}

#[test]
fn mock_is_a_command_line_option() {
    use glorfindel_tui::cli;
    let o = cli::parse(["--mock"]).expect("parse");
    assert!(o.mock && !o.demo);
    assert!(cli::USAGE.contains("--mock"));
    assert!(!cli::parse(Vec::<String>::new()).expect("parse").mock);
}

#[test]
fn mock_runs_from_the_command_line() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_glorfindel-tui"))
        .args(["--mock", "--once"])
        .output()
        .expect("run");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("invoice.pdf.exe"), "{text}");
}
