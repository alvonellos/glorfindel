//! Model, sample source and sanitiser behaviour.

mod common;

use common::record;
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
