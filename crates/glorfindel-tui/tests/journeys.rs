//! Integration tests that walk the journeys in docs/journeys.md end to end.

mod common;

use common::*;
use glorfindel_tui::app::{App, Mode, Screen};
use glorfindel_tui::model::{ScanPhase, Verdict};
use glorfindel_tui::source::{DataSource, SampleSource};
use ratatui::crossterm::event::KeyCode;

#[test]
fn first_run_scan_follow_and_finish() {
    let mut app = App::new(SampleSource::new());
    let first = screen(&mut app);
    assert!(first.contains("SAMPLE DATA"));
    assert!(first.contains("Check your files"));
    assert!(first.contains("Press s to start"));

    keys(&mut app, "s");
    assert_eq!(app.mode, Mode::ScanPrompt);
    assert!(screen(&mut app).contains("Folder to scan:"));
    keys(&mut app, "C:\\Users");
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode, Mode::Normal);
    assert!(screen(&mut app).contains("Scanning"));

    app.tick();
    let s = screen(&mut app);
    assert!(s.contains("1 of 9 files"), "{s}");
    for _ in 0..20 {
        app.tick();
    }
    let s = screen(&mut app);
    assert!(s.contains("finished"));
    assert!(s.contains("Press 5 for what to do next"));
    assert!(s.contains("9 of 9 files"));
    assert!(s.contains("MALICIOUS"));
}

#[test]
fn inspect_the_worst_file() {
    let mut app = done_app();
    keys(&mut app, "2");
    assert_eq!(app.selected_file().unwrap().verdict, Verdict::Malicious);
    press(&mut app, KeyCode::Enter);
    let s = screen(&mut app);
    assert!(s.contains("58 of 72 engines"), "{s}");
    assert!(s.contains("invoice_2026.pdf.exe"));
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn right_to_left_name_is_shown_not_obeyed() {
    let mut app = done_app();
    keys(&mut app, "2");
    keys(&mut app, "j");
    press(&mut app, KeyCode::Enter);
    let s = screen(&mut app);
    assert!(s.contains("<U+202E>"), "{s}");
    assert!(s.contains("WARNING"));
    assert!(!s.contains('\u{202E}'));
}

#[test]
fn search_by_path_then_by_hash() {
    let mut app = done_app();
    keys(&mut app, "/");
    keys(&mut app, "INVOICE");
    assert_eq!(app.screen, Screen::Search);
    assert_eq!(app.hits().len(), 1);
    for _ in 0.."INVOICE".len() {
        press(&mut app, KeyCode::Backspace);
    }
    assert!(app.hits().is_empty());
    keys(&mut app, "0404");
    assert_eq!(app.hits().len(), 1);
    assert_eq!(app.hits()[0].verdict, Verdict::Suspicious);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode, Mode::Normal);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode, Mode::Detail);
}

#[test]
fn a_miss_in_search_is_never_called_safe() {
    let mut app = done_app();
    keys(&mut app, "/zzzz");
    let s = screen(&mut app);
    assert!(s.contains("says nothing about whether it is safe"), "{s}");
}

#[test]
fn check_the_computers() {
    let mut app = done_app();
    keys(&mut app, "4");
    let s = screen(&mut app);
    assert!(s.contains("4 of 5 online"), "{s}");
    assert!(s.contains("SERVER"));
    assert!(s.contains("OFFLINE"));
    assert!(s.contains("server: atlas"));
    assert!(s.contains("388 of 500"));
}

#[test]
fn work_through_after_actions() {
    let mut app = done_app();
    keys(&mut app, "5");
    let before = app.actions().len();
    assert!(before >= 5);
    assert!(screen(&mut app).contains(&format!("{before} left")));
    keys(&mut app, " ");
    assert!(screen(&mut app).contains("[x]"));
    assert!(screen(&mut app).contains(&format!("{} left", before - 1)));
    keys(&mut app, " ");
    assert!(screen(&mut app).contains(&format!("{before} left")));
}

#[test]
fn a_new_scan_clears_old_ticks() {
    let mut app = done_app();
    keys(&mut app, "5 ");
    assert!(app.is_done("isolate"));
    keys(&mut app, "s");
    press(&mut app, KeyCode::Enter);
    assert!(!app.is_done("isolate"));
}

#[test]
fn cancel_needs_confirmation() {
    let mut app = App::new(SampleSource::new());
    app.source.start_scan("/").unwrap();
    keys(&mut app, "x");
    assert_eq!(app.mode, Mode::ConfirmCancel);
    assert!(screen(&mut app).contains("Cancel the scan?"));
    keys(&mut app, "n");
    assert_eq!(app.source.scan().phase, ScanPhase::Running);
    keys(&mut app, "xy");
    assert_eq!(app.source.scan().phase, ScanPhase::Cancelled);
    assert!(screen(&mut app).contains("incomplete"));
    keys(&mut app, "5");
    assert!(app.actions().iter().any(|a| a.id == "rescan"));
}
