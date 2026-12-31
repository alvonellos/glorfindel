//! What is drawn, including hostile data and awkward sizes.

mod common;

use common::*;
use glorfindel_tui::app::App;
use glorfindel_tui::model::{Node, ScanPhase, Verdict};
use glorfindel_tui::ui::{self, MIN_SIZE};
use ratatui::crossterm::event::KeyCode;

#[test]
fn every_screen_and_popup_draws_at_every_size() {
    for (w, h) in [
        (1, 1),
        (20, 5),
        (59, 30),
        (60, 15),
        MIN_SIZE,
        (80, 24),
        (100, 30),
        (250, 80),
    ] {
        for open in ["1", "2", "3", "4", "5", "?", "s", "/a", "2\n", "x"] {
            let mut app = done_app();
            for c in open.chars() {
                if c == '\n' {
                    press(&mut app, KeyCode::Enter);
                } else {
                    keys(&mut app, &c.to_string());
                }
            }
            let out = ui::render_to_string(&mut app, w, h);
            assert_eq!(out.lines().count(), h as usize, "{w}x{h} {open}");
        }
    }
}

#[test]
fn too_small_says_what_is_needed() {
    let mut app = done_app();
    let out = ui::render_to_string(&mut app, 40, 10);
    assert!(out.contains("Terminal too small"));
}

#[test]
fn all_eight_verdict_counts_fit_the_smallest_screen() {
    let mut app = done_app();
    let out = ui::render_to_string(&mut app, MIN_SIZE.0, MIN_SIZE.1);
    for v in Verdict::ALL {
        assert!(out.contains(v.label()), "{} missing from\n{out}", v.label());
    }
}

#[test]
fn escape_sequences_in_names_never_reach_the_screen() {
    let evil = "/tmp/\x1b[2J\x07\r\nx\u{9b}31m";
    let mut app = App::new(Stub::new(vec![record(evil, Verdict::NotFound)]));
    keys(&mut app, "2");
    for _ in 0..2 {
        let out = screen(&mut app);
        assert!(out.chars().all(|c| c == '\n' || !c.is_control()));
        assert!(out.contains("<U+001B>"));
        press(&mut app, KeyCode::Enter);
    }
}

#[test]
fn hostile_computer_names_are_cleaned_too() {
    let mut stub = Stub::new(Vec::new());
    stub.nodes = vec![Node {
        name: "a\x1bb".into(),
        leader: true,
        online: true,
        uptime_secs: 1,
        files_hashed: 0,
    }];
    let mut app = App::new(stub);
    keys(&mut app, "4");
    assert!(!screen(&mut app).contains('\x1b'));
}

#[test]
fn empty_states_explain_themselves() {
    let mut app = App::new(Stub::new(Vec::new()));
    let expect = [
        ("2", "No files yet"),
        ("3", "Type part of a path"),
        ("4", "running alone"),
        ("5", "does not prove the computer is safe"),
    ];
    for (key, text) in expect {
        keys(&mut app, key);
        let out = screen(&mut app);
        assert!(out.contains(text), "screen {key}:\n{out}");
    }
    app.source.scan.phase = ScanPhase::Idle;
    assert!(screen(&mut app).contains("Actions appear"));
    keys(&mut app, "2f");
    assert!(screen(&mut app).contains("No files with this verdict"));
}

#[test]
fn leaderless_group_says_none() {
    let mut app = App::new(Stub::new(Vec::new()));
    assert!(screen(&mut app).contains("leader: none"));
}

#[test]
fn unknown_total_shows_a_count_only() {
    let mut app = App::new(Stub::new(vec![record("/a", Verdict::Pending)]));
    let out = screen(&mut app);
    assert!(out.contains("1 files"));
    assert!(!out.contains("1 / "));
}

#[test]
fn a_long_list_scrolls_to_the_selection() {
    let files = (0..5_000)
        .map(|i| record(&format!("/data/file{i:05}"), Verdict::NoDetections))
        .collect();
    let mut app = App::new(Stub::new(files));
    keys(&mut app, "2G");
    let out = screen(&mut app);
    assert!(out.contains("file04999"));
    assert!(!out.contains("file00000"));
    keys(&mut app, "g");
    assert!(screen(&mut app).contains("file00000"));
}

#[test]
fn verdicts_that_are_not_known_good_are_never_green() {
    for v in Verdict::ALL {
        assert_eq!(
            ui::colour(v) == ratatui::style::Color::Green,
            v == Verdict::KnownGood,
            "{v:?}"
        );
    }
}
