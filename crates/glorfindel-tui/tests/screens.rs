//! Row by row checks of what each screen promises to show.

mod common;

use common::*;
use glorfindel_tui::app::{App, Screen};
use glorfindel_tui::model::{Node, Verdict};
use glorfindel_tui::source::{DataSource, SampleSource};

/// The first drawn line containing `needle`.
fn line_with(text: &str, needle: &str) -> String {
    text.lines()
        .find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no {needle:?} in\n{text}"))
        .to_string()
}

#[test]
fn every_sample_file_row_has_its_verdict_and_computer() {
    let mut app = done_app();
    keys(&mut app, "2");
    let out = screen(&mut app);
    let expect = [
        ("invoice_2026.pdf.exe", "MALICIOUS", "atlas"),
        ("holiday", "MALICIOUS", "atlas"),
        ("svchost.exe", "SUSPICIOUS", "boreas"),
        ("locked.dll", "ERROR", "boreas"),
        ("homebrew-script.ps1", "NOT FOUND", "cirdan"),
        ("driver_setup.msi", "PENDING", "atlas"),
        ("deploy.sh", "NOT CHECKED", "atlas"),
        ("7z.exe", "NO DETECTIONS", "atlas"),
        ("notepad.exe", "KNOWN GOOD", "atlas"),
    ];
    for (file, verdict, node) in expect {
        let row = line_with(&out, file);
        assert!(row.contains(verdict), "{row}");
        assert!(row.contains(node), "{row}");
    }
}

#[test]
fn files_are_listed_worst_first() {
    let mut app = done_app();
    keys(&mut app, "2");
    let order: Vec<usize> = app
        .rows()
        .iter()
        .map(|&i| {
            Verdict::ALL
                .iter()
                .position(|&v| v == app.source.files()[i].verdict)
                .unwrap()
        })
        .collect();
    assert!(order.windows(2).all(|w| w[0] <= w[1]), "{order:?}");
}

#[test]
fn each_filter_shows_only_its_verdict() {
    let mut app = done_app();
    keys(&mut app, "2");
    for verdict in Verdict::ALL {
        keys(&mut app, "f");
        assert_eq!(app.filter, Some(verdict));
        assert!(!app.rows().is_empty(), "the sample data has every verdict");
        assert!(
            app.rows()
                .iter()
                .all(|&i| app.source.files()[i].verdict == verdict)
        );
        assert!(screen(&mut app).contains(&format!("Files: {}", verdict.label())));
    }
    keys(&mut app, "f");
    assert!(screen(&mut app).contains("Files: all (9)"));
}

#[test]
fn scan_screen_counts_match_the_files() {
    let mut app = done_app();
    let out = screen(&mut app);
    for verdict in Verdict::ALL {
        let n = app
            .source
            .files()
            .iter()
            .filter(|f| f.verdict == verdict)
            .count();
        let row = line_with(&out, verdict.label());
        let after = row.split(verdict.label()).nth(1).unwrap();
        assert_eq!(
            after.split_whitespace().next().unwrap(),
            n.to_string(),
            "{row}"
        );
    }
}

#[test]
fn computer_rows_show_role_state_and_uptime() {
    let mut app = done_app();
    keys(&mut app, "4");
    let out = screen(&mut app);
    let atlas = line_with(&out, "14d 8h 0m");
    assert!(atlas.contains("atlas") && atlas.contains("LEADER") && atlas.contains("online"));
    let durin = line_with(&out, "durin");
    assert!(durin.contains("OFFLINE") && durin.contains("member") && !durin.contains("0d"));
    assert!(line_with(&out, "elros").contains("940 files"));
}

#[test]
fn long_computer_names_are_shortened() {
    let mut stub = Stub::new(Vec::new());
    stub.nodes = vec![Node {
        name: "a-very-long-computer-name".into(),
        leader: false,
        online: true,
        uptime_secs: 59,
        files_hashed: 7,
    }];
    let mut app = App::new(stub);
    keys(&mut app, "4");
    let out = screen(&mut app);
    assert!(line_with(&out, "...").contains("member"));
    assert!(out.contains("0d 0h 0m"));
}

#[test]
fn every_screen_has_header_tabs_and_quit_hint() {
    for key in ["1", "2", "3", "4", "5"] {
        let mut app = done_app();
        keys(&mut app, key);
        let out = screen(&mut app);
        assert!(line_with(&out, "glorfindel").contains("SAMPLE DATA"));
        for s in Screen::ALL {
            assert!(out.lines().nth(1).unwrap().contains(s.title()));
        }
        assert!(out.contains("q quit"));
    }
}

#[test]
fn details_show_every_field() {
    let mut app = done_app();
    keys(&mut app, "2");
    app.on_key(ratatui::crossterm::event::KeyCode::Enter.into());
    let out = screen(&mut app);
    for field in [
        "Path:",
        "SHA-256:",
        "Type:",
        "Detections:",
        "Source: VirusTotal",
        "Computer: atlas",
    ] {
        assert!(out.contains(field), "{field}\n{out}");
    }
}

#[test]
fn a_failed_cancel_reports_why() {
    let mut app = App::new(Stub::new(Vec::new()));
    app.source.scan.phase = glorfindel_tui::model::ScanPhase::Running;
    app.source.fail = Some("leader unreachable".into());
    keys(&mut app, "xy");
    assert_eq!(app.message, "leader unreachable");
    assert!(screen(&mut app).contains("leader unreachable"));
}

#[test]
fn ticking_through_a_scan_grows_the_action_list() {
    let mut app = App::new(SampleSource::new());
    app.source.start_scan("/").unwrap();
    let mut last = 0;
    for _ in 0..9 {
        app.tick();
        let now = app.actions().len();
        assert!(now >= last);
        last = now;
    }
    assert_eq!(last, 7);
}
