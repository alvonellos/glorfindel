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
fn all_verdict_counts_fit_the_smallest_screen() {
    let mut app = done_app();
    let out = ui::render_to_string(&mut app, MIN_SIZE.0, MIN_SIZE.1);
    for triage in ["DIRTY 2", "QUESTIONABLE 6", "NO DETECTIONS 1"] {
        assert!(out.contains(triage), "{triage} missing from\n{out}");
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
        you: false,
        leader: true,
        online: true,
        uptime_secs: 1,
        files_hashed: Some(0),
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
    assert!(screen(&mut app).contains("server: none"));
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

#[test]
fn a_first_run_explains_itself_before_anything_else() {
    let mut app = App::new(glorfindel_tui::source::SampleSource::new());
    let out = screen(&mut app);
    for line in [
        "Check your files for known malware.",
        "Only file fingerprints",
        "never uploaded",
        "Press s to start.",
    ] {
        assert!(out.contains(line), "{line}\n{out}");
    }
    assert!(
        !out.contains("MALICIOUS"),
        "no empty counters on a first run"
    );
}

#[test]
fn the_scan_prompt_is_never_empty() {
    let mut app = App::new(glorfindel_tui::source::SampleSource::new());
    keys(&mut app, "s");
    assert!(!app.input.is_empty());
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.message, "Scan started");
}

#[test]
fn the_headline_follows_the_worst_finding() {
    let headline = |files: Vec<_>| screen(&mut App::new(Stub::new(files)));
    assert!(
        headline(vec![record("/a", Verdict::Malicious)]).contains("1 malicious file(s): press 5")
    );
    assert!(headline(vec![record("/a", Verdict::Suspicious)]).contains("Suspicious files found"));
    assert!(headline(vec![record("/a", Verdict::NotFound)]).contains("not proof of safety"));
}

#[test]
fn help_explains_each_verdict_when_there_is_room() {
    let mut app = done_app();
    keys(&mut app, "?");
    let tall = ui::render_to_string(&mut app, 100, 30);
    for v in Verdict::ALL {
        assert!(tall.contains(v.meaning()), "{}", v.label());
    }
    let short = ui::render_to_string(&mut app, 80, 20);
    assert!(!short.contains(Verdict::NotFound.meaning()));
    assert!(short.contains("any key closes this"));
}

#[test]
fn file_details_say_what_to_do() {
    for (verdict, advice) in [
        (Verdict::Malicious, "Do not open it."),
        (Verdict::Suspicious, "Do not run it until"),
        (Verdict::KnownGood, "What to do: Nothing."),
        (Verdict::NoDetections, "If you do not recognise it"),
    ] {
        let mut app = App::new(Stub::new(vec![record("/a", verdict)]));
        keys(&mut app, "2");
        press(&mut app, KeyCode::Enter);
        let out = screen(&mut app);
        assert!(
            out.contains(advice) && out.contains("Esc goes back"),
            "{out}"
        );
    }
}

#[test]
fn a_missing_hash_is_named_as_missing() {
    let mut file = record("/a", Verdict::Error);
    file.sha256.clear();
    let mut app = App::new(Stub::new(vec![file]));
    keys(&mut app, "2");
    press(&mut app, KeyCode::Enter);
    assert!(screen(&mut app).contains("SHA-256: unavailable"));
}
