//! Model, sample source and sanitiser behaviour.

mod common;

use common::record;
use glorfindel_tui::cli::{default_token_file, parse};
use glorfindel_tui::model::{Quota, ScanPhase, ScanStatus, Verdict, after_actions};
use glorfindel_tui::sanitize::{clean, fit, is_deceptive};
use glorfindel_tui::source::{DataSource, SampleSource};
use unicode_width::UnicodeWidthStr;

#[test]
fn each_verdict_produces_only_its_actions() {
    let ids = |v| {
        after_actions(&[record("/a", v)], ScanPhase::Done)
            .iter()
            .map(|a| a.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(Verdict::Malicious), ["isolate", "remove", "rotate"]);
    assert_eq!(ids(Verdict::Suspicious), ["review"]);
    assert_eq!(ids(Verdict::NotFound), ["unknown"]);
    assert_eq!(ids(Verdict::Pending), ["pending"]);
    assert_eq!(ids(Verdict::Error), ["errors"]);
    assert!(ids(Verdict::NotChecked).is_empty());
    assert!(ids(Verdict::NoDetections).is_empty());
    assert!(ids(Verdict::KnownGood).is_empty());
}

#[test]
fn action_text_carries_the_count() {
    let files = [
        record("/a", Verdict::NotFound),
        record("/b", Verdict::NotFound),
    ];
    let a = after_actions(&files, ScanPhase::Done);
    assert!(a[0].text.contains("2 unknown"));
}

#[test]
fn verdict_labels_are_distinct() {
    let mut labels: Vec<_> = Verdict::ALL.iter().map(|v| v.label()).collect();
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), Verdict::ALL.len());
}

#[test]
fn ratio_handles_unknown_zero_and_overrun() {
    let mut s = ScanStatus {
        phase: ScanPhase::Running,
        root: String::new(),
        files_done: 3,
        files_total: None,
        current: String::new(),
        flagged: 0,
    };
    assert_eq!(s.ratio(), None);
    s.files_total = Some(0);
    assert_eq!(s.ratio(), None);
    s.files_total = Some(2);
    assert_eq!(s.ratio(), Some(1.0));
}

#[test]
fn quota_left() {
    let q = Quota {
        day_used: 1,
        day_limit: 500,
        minute_limit: 4,
    };
    assert_eq!(q.day_left(), 499);
}

#[test]
fn sample_source_rules() {
    let mut s = SampleSource::default();
    assert_eq!(s.start_scan("  "), Err("Type a folder to scan".into()));
    assert_eq!(s.cancel_scan(), Err("No scan is running".into()));
    s.start_scan(" /x ").unwrap();
    assert_eq!(s.scan().root, "/x");
    assert!(s.start_scan("/y").is_err());
    let before = s.revision();
    s.tick();
    assert!(s.revision() > before);
    s.cancel_scan().unwrap();
    let frozen = s.files().len();
    s.tick();
    assert_eq!(s.files().len(), frozen);
}

#[test]
fn sample_search_limits_and_ignores_empty() {
    let s = SampleSource::finished();
    assert!(s.search("", 10).is_empty());
    assert_eq!(s.search("c:", 3).len(), 3);
    assert!(s.search("no-such-thing", 10).is_empty());
}

#[test]
fn fit_never_exceeds_the_width() {
    let inputs = [
        "",
        "a",
        "C:/a/very/long/path/to/some/file.exe",
        "/\u{4E16}\u{754C}/\u{4E16}\u{754C}.bin",
        "x\u{202E}y\x1bz",
    ];
    for input in inputs {
        for width in 0..50 {
            let out = fit(input, width);
            assert!(out.width() <= width, "{input:?} at {width}: {out:?}");
            assert!(!is_deceptive(&out));
        }
    }
}

#[test]
fn clean_is_idempotent() {
    let once = clean("a\u{200B}b\nc");
    assert_eq!(clean(&once), once);
    assert_eq!(once, "a<U+200B>b<U+000A>c");
}

#[test]
fn fit_keeps_the_file_name() {
    assert!(fit("/a/b/c/d/e/f/g/h/payload.exe", 20).ends_with("payload.exe"));
}

#[test]
fn command_line_defaults_to_the_local_server() {
    let o = parse(Vec::<String>::new()).unwrap();
    assert!(!o.demo && !o.once && !o.help);
    assert_eq!(o.addr.to_string(), "127.0.0.1:7878");
    assert_eq!(o.token_file, None);
}

#[test]
fn command_line_reads_every_option() {
    let o = parse([
        "--demo",
        "--once",
        "-h",
        "--addr",
        "127.0.0.1:9",
        "--token-file",
        "t",
    ])
    .unwrap();
    assert!(o.demo && o.once && o.help);
    assert_eq!(o.addr.port(), 9);
    assert_eq!(o.token_file.as_deref(), Some(std::path::Path::new("t")));
    assert!(parse(["--help"]).unwrap().help);
    assert!(parse(["--addr", "[::1]:7878"]).is_ok());
}

#[test]
fn command_line_mistakes_are_explained() {
    let why = |args: &[&str]| parse(args.iter().copied()).unwrap_err();
    assert!(why(&["--addr"]).contains("needs a value"));
    assert!(why(&["--token-file"]).contains("needs a value"));
    assert!(why(&["--addr", "host"]).contains("not an address"));
    assert!(why(&["--addr", "192.168.1.5:80"]).contains("on this computer"));
    assert!(why(&["--addr", "0.0.0.0:80"]).contains("on this computer"));
    assert!(why(&["scan"]).contains("unknown option"));
}

#[test]
fn the_default_token_file_is_in_the_glorfindel_folder() {
    let path = default_token_file().expect("tests run with a home folder");
    assert!(path.ends_with("glorfindel/api.token"), "{path:?}");
}

#[test]
fn every_verdict_has_a_plain_meaning_and_none_promises_safety() {
    for v in Verdict::ALL {
        let meaning = v.meaning();
        assert!(!meaning.is_empty());
        assert!(
            !meaning.contains("is safe") || meaning.contains("not proof"),
            "{meaning}"
        );
    }
}

#[test]
fn isolation_advice_names_the_affected_computers_once_each() {
    let mut files: Vec<_> = ["boreas", "atlas", "boreas"]
        .iter()
        .map(|_| record("/a", Verdict::Malicious))
        .collect();
    for (file, node) in files.iter_mut().zip(["boreas", "atlas", "boreas"]) {
        file.node = node.to_string();
    }
    let actions = after_actions(&files, ScanPhase::Done);
    assert!(
        actions[0]
            .text
            .starts_with("Disconnect atlas, boreas from the network"),
        "{}",
        actions[0].text
    );
}

#[test]
fn isolation_advice_says_this_computer_when_it_has_no_name() {
    for name in ["", "local"] {
        let mut file = record("/a", Verdict::Malicious);
        file.node = name.to_string();
        assert!(
            after_actions(&[file], ScanPhase::Done)[0]
                .text
                .contains("this computer")
        );
    }
}

#[test]
fn a_failed_scan_asks_for_a_rescan() {
    assert_eq!(after_actions(&[], ScanPhase::Failed)[0].id, "rescan");
}
