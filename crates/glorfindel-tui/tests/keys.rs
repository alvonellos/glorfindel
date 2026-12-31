//! Every key in every mode.

mod common;

use common::*;
use glorfindel_tui::app::{App, Mode, Screen};
use glorfindel_tui::model::Verdict;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

#[test]
fn number_keys_and_tab_order() {
    let mut app = done_app();
    for (i, s) in Screen::ALL.iter().enumerate() {
        keys(&mut app, &(i + 1).to_string());
        assert_eq!(app.screen, *s);
    }
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.screen, Screen::Scan, "wraps forward");
    press(&mut app, KeyCode::BackTab);
    assert_eq!(app.screen, Screen::Actions, "wraps backward");
    press(&mut app, KeyCode::Right);
    assert_eq!(app.screen, Screen::Scan);
    press(&mut app, KeyCode::Left);
    assert_eq!(app.screen, Screen::Actions);
}

#[test]
fn movement_stays_inside_the_list() {
    let mut app = done_app();
    keys(&mut app, "2");
    let last = app.len() - 1;
    keys(&mut app, "k");
    assert_eq!(app.selected, 0);
    keys(&mut app, "G");
    assert_eq!(app.selected, last);
    keys(&mut app, "j");
    assert_eq!(app.selected, last);
    keys(&mut app, "g");
    press(&mut app, KeyCode::PageDown);
    assert_eq!(app.selected, last);
    press(&mut app, KeyCode::PageUp);
    assert_eq!(app.selected, 0);
    press(&mut app, KeyCode::End);
    press(&mut app, KeyCode::Home);
    assert_eq!(app.selected, 0);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Up);
    assert_eq!(app.selected, 0);
}

#[test]
fn moving_on_an_empty_screen_is_harmless() {
    let mut app = App::new(Stub::new(Vec::new()));
    keys(&mut app, "2jkG");
    press(&mut app, KeyCode::Enter);
    assert!(app.is_empty());
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn release_events_are_ignored() {
    let mut app = done_app();
    let mut ev = KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE);
    ev.kind = KeyEventKind::Release;
    app.on_key(ev);
    assert_eq!(app.screen, Screen::Scan);
}

#[test]
fn ctrl_c_quits_from_any_mode_and_other_ctrl_keys_do_nothing() {
    for open in ["s", "/", "?"] {
        let mut app = done_app();
        keys(&mut app, open);
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.quit, "from {open}");
    }
    let mut app = done_app();
    app.on_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::CONTROL));
    assert!(!app.quit);
}

#[test]
fn q_quits_only_as_a_command() {
    let mut app = done_app();
    keys(&mut app, "/q");
    assert!(!app.quit);
    assert_eq!(app.query, "q");
    press(&mut app, KeyCode::Esc);
    keys(&mut app, "q");
    assert!(app.quit);
}

#[test]
fn help_closes_on_any_key() {
    let mut app = done_app();
    keys(&mut app, "?");
    assert!(screen(&mut app).contains("Ctrl-C"));
    keys(&mut app, "q");
    assert_eq!(app.mode, Mode::Normal);
    assert!(!app.quit);
}

#[test]
fn detail_stays_open_for_unrelated_keys() {
    let mut app = done_app();
    keys(&mut app, "2");
    press(&mut app, KeyCode::Enter);
    keys(&mut app, "j");
    assert_eq!(app.mode, Mode::Detail);
    keys(&mut app, "q");
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn scan_prompt_edits_and_rejects_empty() {
    let mut app = App::new(Stub::new(Vec::new()));
    app.source.scan.root.clear();
    app.source.fail = Some("Type a folder to scan".into());
    keys(&mut app, "sab");
    press(&mut app, KeyCode::Backspace);
    assert_eq!(app.input, if cfg!(windows) { "C:\\a" } else { "/a" });
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode, Mode::ScanPrompt, "stays open to fix the input");
    assert_eq!(app.message, "Type a folder to scan");
    press(&mut app, KeyCode::F(1));
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn cancel_without_a_scan_says_so() {
    let mut app = done_app();
    keys(&mut app, "x");
    assert_eq!(app.mode, Mode::Normal);
    assert_eq!(app.message, "No scan is running");
}

#[test]
fn filter_works_only_where_files_are_listed() {
    let mut app = done_app();
    keys(&mut app, "4f");
    assert_eq!(app.filter, None);
    keys(&mut app, "2f");
    assert_eq!(app.filter, Some(Verdict::Malicious));
    assert_eq!(app.rows().len(), 2);
}

#[test]
fn search_arrows_move_results_while_typing() {
    let mut app = done_app();
    keys(&mut app, "/exe");
    assert!(app.hits().len() > 1);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.selected, 1);
    press(&mut app, KeyCode::Up);
    assert_eq!(app.selected, 0);
    press(&mut app, KeyCode::F(2));
    assert_eq!(app.mode, Mode::SearchInput);
}
