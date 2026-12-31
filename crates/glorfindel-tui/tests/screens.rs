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
fn every_sample_file_row_has_its_verdict() {
    let mut app = done_app();
    keys(&mut app, "2");
    let out = screen(&mut app);
    let expect = [
        ("invoice_2026.pdf.exe", "MALICIOUS", "atlas"),
        ("holiday", "MALICIOUS", "atlas"),
        ("svchost.exe", "SUSPICIOUS", "boreas"),
        ("locked.dll", "ERROR", "boreas"),
        ("homebrew-script.ps1", "UNKNOWN", "cirdan"),
        ("driver_setup.msi", "WAITING", "atlas"),
        ("deploy.sh", "SKIPPED", "atlas"),
        ("7z.exe", "NO DETECTIONS", "atlas"),
        ("notepad.exe", "KNOWN SOFTWARE", "atlas"),
    ];
    for (file, verdict, _) in expect {
        let row = line_with(&out, file);
        assert!(row.contains(verdict), "{row}");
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
fn dashboard_counts_match_the_files() {
    use glorfindel_tui::model::Triage;
    let mut app = done_app();
    let out = screen(&mut app);
    for triage in [Triage::Dirty, Triage::Questionable, Triage::NoDetections] {
        let n = app
            .source
            .files()
            .iter()
            .filter(|f| f.verdict.triage() == triage)
            .count();
        assert!(out.contains(&format!("{} {n}", triage.label())), "{out}");
    }
}

#[test]
fn computer_rows_show_role_state_and_uptime() {
    let mut app = done_app();
    keys(&mut app, "4");
    let out = screen(&mut app);
    let atlas = line_with(&out, "14d 8h 0m");
    assert!(atlas.contains("atlas") && atlas.contains("SERVER") && atlas.contains("online"));
    let durin = line_with(&out, "durin");
    assert!(durin.contains("OFFLINE") && !durin.contains("SERVER") && !durin.contains("0d"));
    assert!(line_with(&out, "elros").contains("940 files"));
}

#[test]
fn long_computer_names_are_shortened() {
    let mut stub = Stub::new(Vec::new());
    stub.nodes = vec![Node {
        name: "a-very-long-computer-name".into(),
        you: false,
        leader: false,
        online: true,
        uptime_secs: 59,
        files_hashed: Some(7),
    }];
    let mut app = App::new(stub);
    keys(&mut app, "4");
    let out = screen(&mut app);
    assert!(!line_with(&out, "...").contains("SERVER"));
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

#[test]
fn an_unlistable_result_is_never_reported_as_nothing_found() {
    struct Unlisted(Stub);
    impl DataSource for Unlisted {
        fn name(&self) -> &str {
            "LIVE"
        }
        fn tick(&mut self) {}
        fn scan(&self) -> &glorfindel_tui::model::ScanStatus {
            self.0.scan()
        }
        fn files(&self) -> &[glorfindel_tui::model::FileRecord] {
            &[]
        }
        fn files_note(&self) -> Option<&str> {
            Some("not supported yet")
        }
        fn revision(&self) -> u64 {
            1
        }
        fn quota(&self) -> Option<glorfindel_tui::model::Quota> {
            None
        }
        fn nodes(&self) -> &[Node] {
            &[]
        }
        fn search(&self, _: &str, _: usize) -> Vec<glorfindel_tui::model::FileRecord> {
            Vec::new()
        }
        fn start_scan(&mut self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn cancel_scan(&mut self) -> Result<(), String> {
            Ok(())
        }
    }
    let mut app = App::new(Unlisted(Stub::new(Vec::new())));
    let out = screen(&mut app);
    assert!(
        out.contains("Do not read this as safe") && !out.contains("Nothing flagged"),
        "{out}"
    );
    assert!(out.contains("lookups left today: unknown"));
    app.source.0.scan.flagged = 3;
    assert!(screen(&mut app).contains("3 file(s) flagged"));
    keys(&mut app, "5");
    assert!(screen(&mut app).contains("3 file(s) were flagged"));
}
