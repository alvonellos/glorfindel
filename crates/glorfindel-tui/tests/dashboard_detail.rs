//! Closer checks of the dashboard: which columns show at which width, what the
//! summary and detail strip say, and how keys behave on each screen.
//!
//! 2026-12-31 Claude (for alvonellos): one behaviour per test, so a failure names it.

mod common;

use common::*;
use glorfindel_tui::app::{App, Mode, Screen};
use glorfindel_tui::model::{ScanPhase, Triage, Verdict, date};
use glorfindel_tui::source::{DataSource, SampleSource};
use glorfindel_tui::ticks::{MemoryTicks, Ticks};
use glorfindel_tui::ui;
use ratatui::crossterm::event::KeyCode;

/// The column heading row of the file table at a given width.
fn heading(width: u16) -> String {
    let mut app = done_app();
    let out = ui::render_to_string(&mut app, width, 30);
    out.lines()
        .find(|l| l.contains("Status") && l.contains("Name"))
        .unwrap_or_else(|| panic!("no heading in\n{out}"))
        .to_string()
}

fn assert_columns(width: u16, shown: &[&str], hidden: &[&str]) {
    let head = heading(width);
    for column in shown {
        assert!(head.contains(column), "{column} missing at {width}: {head}");
    }
    for column in hidden {
        assert!(!head.contains(column), "{column} shown at {width}: {head}");
    }
}

#[test]
fn sixty_columns_keep_only_status_and_name() {
    assert_columns(
        60,
        &["Status", "Name"],
        &["Why", "Hits", "Seen", "Modified", "Virus name"],
    );
}

#[test]
fn eighty_columns_add_the_reason_and_hits() {
    assert_columns(80, &["Why", "Hits"], &["Seen", "Nodes", "Modified"]);
}

#[test]
fn a_hundred_columns_add_seen_and_nodes() {
    assert_columns(100, &["Seen", "Nodes"], &["Last seen", "Modified"]);
}

#[test]
fn a_hundred_and_thirty_columns_add_the_dates() {
    assert_columns(130, &["Last seen", "Modified"], &["Virus name", "Created"]);
}

#[test]
fn a_very_wide_terminal_shows_every_column() {
    assert_columns(
        200,
        &[
            "Why",
            "Hits",
            "Seen",
            "Nodes",
            "Last seen",
            "Modified",
            "Virus name",
            "Created",
            "Accessed",
        ],
        &[],
    );
}

#[test]
fn no_row_is_wider_than_the_terminal() {
    for width in [60, 80, 100, 130, 180] {
        let mut app = done_app();
        let out = ui::render_to_string(&mut app, width, 30);
        for line in out.lines() {
            assert_eq!(line.chars().count(), width as usize, "{line}");
        }
    }
}

#[test]
fn rows_show_the_file_name_without_its_folders() {
    let mut app = done_app();
    let out = screen(&mut app);
    let row = out
        .lines()
        .find(|l| l.contains("[ ]") && l.contains("svchost.exe"))
        .expect("row");
    assert!(!row.contains('\\'), "{row}");
}

#[test]
fn the_detail_strip_follows_the_selection() {
    let mut app = App::new(Stub::new(vec![
        record("/one/first.bin", Verdict::Malicious),
        record("/two/second.bin", Verdict::KnownGood),
    ]));
    assert!(screen(&mut app).contains("/one/first.bin"));
    press(&mut app, KeyCode::Down);
    let out = screen(&mut app);
    assert!(out.contains("/two/second.bin"), "{out}");
    assert!(out.contains("What to do: Nothing."), "{out}");
}

#[test]
fn a_short_window_drops_the_strip_before_the_table() {
    let mut app = done_app();
    let out = ui::render_to_string(&mut app, 80, 18);
    assert!(out.contains("Status"), "{out}");
    assert!(!out.contains("What to do:"), "{out}");
}

#[test]
fn a_clean_only_scan_still_does_not_promise_safety() {
    let mut app = App::new(Stub::new(vec![record("/a", Verdict::KnownGood)]));
    let out = screen(&mut app);
    assert!(out.contains("NO DETECTIONS 1"), "{out}");
    assert!(out.contains("not proof of safety"), "{out}");
}

#[test]
fn a_cancelled_scan_says_results_are_incomplete() {
    let mut stub = Stub::new(vec![record("/a", Verdict::KnownGood)]);
    stub.scan.phase = ScanPhase::Cancelled;
    let out = screen(&mut App::new(stub));
    assert!(out.contains("results are incomplete"), "{out}");
}

#[test]
fn a_failed_scan_says_results_are_incomplete() {
    let mut stub = Stub::new(Vec::new());
    stub.scan.phase = ScanPhase::Failed;
    let out = screen(&mut App::new(stub));
    assert!(out.contains("Failed (results are incomplete)"), "{out}");
}

#[test]
fn the_count_says_when_the_total_is_not_known_yet() {
    let mut stub = Stub::new(Vec::new());
    stub.scan.phase = ScanPhase::Running;
    stub.scan.files_done = 7;
    let out = screen(&mut App::new(stub));
    assert!(out.contains("7 files (still counting)"), "{out}");
}

#[test]
fn a_network_with_no_computers_names_no_server() {
    let out = screen(&mut App::new(Stub::new(Vec::new())));
    assert!(
        out.contains("Computers 0 of 0 online  server none"),
        "{out}"
    );
}

#[test]
fn escape_without_a_filter_does_nothing() {
    let mut app = done_app();
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.screen, Screen::Scan);
    assert_eq!(app.mode, Mode::Normal);
    assert!(!app.quit);
}

#[test]
fn a_filter_with_no_matches_says_how_to_move_on() {
    let mut app = App::new(Stub::new(vec![record("/a", Verdict::KnownGood)]));
    keys(&mut app, "f");
    let out = screen(&mut app);
    assert!(out.contains("No files with this verdict"), "{out}");
}

#[test]
fn pause_without_a_scan_explains_itself() {
    let mut app = done_app();
    keys(&mut app, "p");
    assert!(!app.message.is_empty());
    assert_eq!(app.source.scan().phase, ScanPhase::Done);
}

#[test]
fn a_source_that_cannot_pause_says_so() {
    let mut app = App::new(Stub::new(Vec::new()));
    keys(&mut app, "p");
    assert_eq!(app.message, "The scanner cannot pause yet");
}

#[test]
fn a_paused_scan_can_still_be_cancelled() {
    let mut app = App::new(SampleSource::new());
    app.source.start_scan("/").expect("start");
    keys(&mut app, "pxy");
    assert_eq!(app.source.scan().phase, ScanPhase::Cancelled);
}

#[test]
fn space_on_the_computers_screen_ticks_nothing() {
    let mut app = done_app();
    keys(&mut app, "4 1");
    assert!(!screen(&mut app).contains("[x]"));
}

#[test]
fn space_on_a_fine_file_explains_why_not() {
    let mut app = App::new(Stub::new(vec![record("/a", Verdict::KnownGood)]));
    keys(&mut app, " ");
    assert!(!screen(&mut app).contains("[x]"));
    assert!(!app.message.is_empty());
}

#[test]
fn ticks_show_on_files_and_search_too() {
    let mut app = done_app();
    keys(&mut app, " 2");
    assert!(screen(&mut app).contains("[x]"));
    keys(&mut app, "/invoice");
    assert!(screen(&mut app).contains("[x]"));
}

#[test]
fn a_suspicious_file_can_be_ticked_and_unticked() {
    let mut ticks = MemoryTicks::default();
    let file = record("/s", Verdict::Suspicious);
    assert!(ticks.toggle_file(&file).expect("tick"));
    assert!(ticks.marked(&file));
    assert!(!ticks.toggle_file(&file).expect("untick"));
    assert!(!ticks.marked(&file));
}

#[test]
fn done_marks_toggle_and_clear() {
    let mut ticks = MemoryTicks::default();
    ticks.toggle_done("isolate").expect("done");
    assert!(ticks.done("isolate"));
    ticks.clear_done().expect("clear");
    assert!(!ticks.done("isolate"));
}

#[test]
fn bytes_use_the_largest_readable_unit() {
    for (n, text) in [
        (1u64, "1 B"),
        (1023, "1023 B"),
        (1024, "1.0 KB"),
        (1 << 20, "1.0 MB"),
        (1 << 30, "1.0 GB"),
        (1 << 40, "1.0 TB"),
        (1 << 50, "1024.0 TB"),
    ] {
        assert_eq!(ui::bytes(n), text);
    }
}

#[test]
fn dates_cross_month_and_year_edges() {
    for (secs, text) in [
        (86_399, "1970-01-01"),
        (86_400, "1970-01-02"),
        (31_535_999, "1970-12-31"),
        (31_536_000, "1971-01-01"),
        (1_798_675_200, "2026-12-31"),
    ] {
        assert_eq!(date(Some(secs)), text);
    }
}

#[test]
fn triage_words_are_the_three_that_were_asked_for() {
    assert_eq!(Triage::Dirty.label(), "DIRTY");
    assert_eq!(Triage::Questionable.label(), "QUESTIONABLE");
    assert_eq!(Triage::NoDetections.label(), "NO DETECTIONS");
}

#[test]
fn every_tab_draws_at_the_smallest_size() {
    for key in ["1", "2", "3", "4", "5", "?"] {
        let mut app = done_app();
        keys(&mut app, key);
        let (w, h) = ui::MIN_SIZE;
        let out = ui::render_to_string(&mut app, w, h);
        assert!(out.contains("glorfindel"), "{key}\n{out}");
        assert!(!out.contains("too small"), "{key}\n{out}");
    }
}

#[test]
fn the_sample_history_reaches_the_table() {
    let mut app = done_app();
    let out = ui::render_to_string(&mut app, 200, 30);
    assert!(out.contains("Trojan.GenericKD"), "{out}");
    let history = &app.source.files()[0].history;
    assert!(history.seen.is_some() && history.nodes_seen.is_some());
    assert!(out.contains(&date(history.modified)), "{out}");
}

#[test]
fn help_lists_every_key_the_dashboard_uses() {
    let mut app = done_app();
    keys(&mut app, "?");
    let out = screen(&mut app);
    for line in [
        "change screen",
        "start a scan",
        "pause or carry on",
        "cancel the scan",
        "search",
        "file details",
        "mark a file for quarantine",
        "show all",
        "quit",
    ] {
        assert!(out.contains(line), "{line}\n{out}");
    }
}

#[test]
fn any_key_leaves_help() {
    for code in [KeyCode::Esc, KeyCode::Enter, KeyCode::Char('q')] {
        let mut app = done_app();
        keys(&mut app, "?");
        press(&mut app, code);
        assert_eq!(app.mode, Mode::Normal);
        assert!(!app.quit);
    }
}

#[test]
fn q_leaves_details_without_quitting() {
    let mut app = done_app();
    press(&mut app, KeyCode::Enter);
    keys(&mut app, "q");
    assert_eq!(app.mode, Mode::Normal);
    assert!(!app.quit);
}

#[test]
fn details_open_from_the_files_screen_too() {
    let mut app = done_app();
    keys(&mut app, "2");
    press(&mut app, KeyCode::Enter);
    let out = screen(&mut app);
    assert!(out.contains("File (Esc goes back)"), "{out}");
    assert!(out.contains("Virus names:"), "{out}");
    assert!(!out.contains("This computer"), "{out}");
}

#[test]
fn details_show_history_and_dashes_for_what_is_unknown() {
    let mut app = App::new(Stub::new(vec![record("/a", Verdict::Error)]));
    press(&mut app, KeyCode::Enter);
    let out = screen(&mut app);
    for line in [
        "Seen -  Computers -  Last seen -",
        "Created -  Accessed -  Modified - (UTC)",
        "Virus names: -",
        "QUESTIONABLE",
    ] {
        assert!(out.contains(line), "{line}\n{out}");
    }
}

#[test]
fn the_cancel_question_is_answered_in_the_footer() {
    let mut app = App::new(SampleSource::new());
    app.source.start_scan("/").expect("start");
    keys(&mut app, "x");
    let out = screen(&mut app);
    assert!(out.contains("Cancel the scan? y cancels it"), "{out}");
    assert!(out.contains("This computer"), "{out}");
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.mode, Mode::Normal);
    assert_eq!(app.source.scan().phase, ScanPhase::Running);
}

#[test]
fn the_folder_prompt_sits_inside_the_scanned_panel() {
    let mut app = done_app();
    keys(&mut app, "s");
    let out = screen(&mut app);
    let panel = out.find("Scanned").expect("panel");
    let prompt = out.find("Folder to scan:").expect("prompt");
    assert!(prompt > panel, "{out}");
    assert!(out.contains("Enter start  Esc back"), "{out}");
}

#[test]
fn each_screen_has_its_own_hint() {
    for (key, hint) in [
        ("1", "p pause"),
        ("2", "f filter"),
        ("3", "/ search"),
        ("4", "/ search"),
        ("5", "Space mark done"),
    ] {
        let mut app = done_app();
        keys(&mut app, key);
        let out = screen(&mut app);
        let last = out.lines().last().expect("footer");
        assert!(last.contains(hint), "{key}: {last}");
    }
}

#[test]
fn actions_can_be_ticked_and_cleared_by_a_new_scan() {
    let mut app = done_app();
    keys(&mut app, "5 ");
    let first = app.actions()[0].id;
    assert!(app.is_done(first));
    keys(&mut app, "s");
    press(&mut app, KeyCode::Enter);
    assert!(!app.is_done(first));
}

#[test]
fn a_new_scan_keeps_quarantine_ticks() {
    let mut app = done_app();
    keys(&mut app, " ");
    let file = app.selected_file().expect("a file").clone();
    assert!(app.ticks.marked(&file));
    keys(&mut app, "s");
    press(&mut app, KeyCode::Enter);
    assert!(app.ticks.marked(&file));
}

#[test]
fn bad_addresses_and_options_are_refused() {
    use glorfindel_tui::cli::parse;
    for args in [
        vec!["--addr"],
        vec!["--addr", "8.8.8.8:80"],
        vec!["--token-file"],
        vec!["--mocks"],
    ] {
        assert!(parse(args.clone()).is_err(), "{args:?}");
    }
}

#[test]
fn options_can_be_combined() {
    use glorfindel_tui::cli::parse;
    let o = parse([
        "--mock",
        "--once",
        "--addr",
        "127.0.0.1:9000",
        "--token-file",
        "t",
    ])
    .expect("parse");
    assert!(o.mock && o.once && !o.demo && !o.help);
    assert_eq!(o.addr.port(), 9000);
    assert_eq!(o.token_file.as_deref(), Some(std::path::Path::new("t")));
}

#[test]
fn two_pretend_servers_do_not_share_a_port() {
    use glorfindel_tui::mock::MockServer;
    let first = MockServer::start().expect("first");
    let second = MockServer::start().expect("second");
    assert_ne!(first.addr, second.addr);
    assert!(first.addr.ip().is_loopback() && second.addr.ip().is_loopback());
}

#[test]
fn a_pretend_server_refuses_a_wrong_token() {
    use glorfindel_tui::mock::MockServer;
    use glorfindel_tui::remote::ApiSource;
    let first = MockServer::start().expect("first");
    let other = MockServer::start().expect("other");
    let source = ApiSource::connect(first.addr, other.token.clone()).expect("client");
    let mut app = App::new(source);
    std::thread::sleep(std::time::Duration::from_millis(700));
    app.tick();
    assert!(app.source.files().is_empty());
}

#[test]
fn the_default_token_file_is_in_the_glorfindel_folder() {
    let path = glorfindel_tui::cli::default_token_file().expect("home");
    assert!(path.ends_with("glorfindel/api.token"), "{path:?}");
}

#[test]
fn a_tiny_terminal_only_says_it_is_too_small() {
    let mut app = done_app();
    for (w, h) in [(59, 30), (100, 15), (20, 5)] {
        let out = ui::render_to_string(&mut app, w, h);
        assert!(out.contains("small"), "{w}x{h}\n{out}");
        assert!(!out.contains("This computer"), "{out}");
    }
}

#[test]
fn control_c_quits_from_any_mode() {
    use ratatui::crossterm::event::{KeyEvent, KeyModifiers};
    for start in ["", "?", "s", "/"] {
        let mut app = done_app();
        keys(&mut app, start);
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.quit, "{start}");
    }
}

#[test]
fn key_releases_are_ignored() {
    use ratatui::crossterm::event::{KeyEvent, KeyEventKind, KeyModifiers};
    let mut app = done_app();
    let mut key = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);
    key.kind = KeyEventKind::Release;
    app.on_key(key);
    assert!(!app.quit);
}

#[test]
fn tab_walks_all_five_screens_and_returns() {
    let mut app = done_app();
    for expected in [
        Screen::Files,
        Screen::Search,
        Screen::Computers,
        Screen::Actions,
        Screen::Scan,
    ] {
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.screen, expected);
    }
    press(&mut app, KeyCode::BackTab);
    assert_eq!(app.screen, Screen::Actions);
}

#[test]
fn moving_stops_at_both_ends_of_the_table() {
    let mut app = done_app();
    press(&mut app, KeyCode::Up);
    assert_eq!(app.selected, 0);
    for _ in 0..50 {
        press(&mut app, KeyCode::Down);
    }
    assert_eq!(app.selected, app.rows().len() - 1);
}

#[test]
fn page_keys_and_home_and_end_reach_the_edges() {
    let mut app = done_app();
    press(&mut app, KeyCode::End);
    assert_eq!(app.selected, app.rows().len() - 1);
    press(&mut app, KeyCode::Home);
    assert_eq!(app.selected, 0);
    press(&mut app, KeyCode::PageDown);
    assert_eq!(app.selected, app.rows().len() - 1);
    press(&mut app, KeyCode::PageUp);
    assert_eq!(app.selected, 0);
}
