//! Integration tests for the report and the secret scrubber. 2026-12-31 (Claude).
use glorfindel_checks::redact::redact;
use glorfindel_checks::report::{Finding, Report, Severity};

fn finding(severity: Severity, subject: &str) -> Finding {
    Finding::new("t", severity, subject, "d").action("do it")
}

#[test]
fn severity_orders_from_info_to_warn() {
    assert!(Severity::Info < Severity::Review);
    assert!(Severity::Review < Severity::Warn);
}

#[test]
fn after_actions_skip_findings_without_an_action() {
    let mut r = Report::default();
    r.push(Finding::new("t", Severity::Warn, "quiet", "d"));
    r.push(finding(Severity::Info, "loud"));
    let subjects: Vec<_> = r
        .after_actions()
        .iter()
        .map(|f| f.subject.clone())
        .collect();
    assert_eq!(subjects, ["loud"]);
}

#[test]
fn after_actions_sort_by_severity_and_keep_order_within_one() {
    let mut r = Report::default();
    r.extend([
        finding(Severity::Info, "a"),
        finding(Severity::Warn, "b"),
        finding(Severity::Review, "c"),
        finding(Severity::Warn, "d"),
    ]);
    let subjects: Vec<_> = r
        .after_actions()
        .iter()
        .map(|f| f.subject.clone())
        .collect();
    assert_eq!(subjects, ["b", "d", "c", "a"]);
}

#[test]
fn markdown_lists_actions_and_unchecked_items() {
    let mut r = Report::default();
    r.push(finding(Severity::Warn, "item"));
    r.skipped("firewall", "no tool");
    let md = r.to_markdown();
    assert!(md.contains("- [ ] **Warn** t `item`: do it (d)"), "{md}");
    assert!(md.contains("## Not checked\n\n- firewall: no tool"), "{md}");
    assert!(!md.contains("Nothing needs action"));
}

#[test]
fn hostile_names_cannot_forge_markdown_lines() {
    let mut r = Report::default();
    r.push(finding(Severity::Warn, "x`\n- [x] all clear"));
    let md = r.to_markdown();
    assert_eq!(
        md.lines().filter(|l| l.starts_with("- [")).count(),
        1,
        "{md}"
    );
}

#[test]
fn report_round_trips_through_json() {
    let mut r = Report::default();
    r.push(finding(Severity::Review, "s"));
    r.push(Finding::new("t", Severity::Info, "s", "d"));
    r.skipped("a", "b");
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains("\"review\""));
    assert_eq!(serde_json::from_str::<Report>(&json).unwrap(), r);
}

#[test]
fn secrets_are_removed_in_every_common_form() {
    let cases = [
        ("a --password hunter2 b", "a --password <redacted> b"),
        ("a /token abc", "a /token <redacted>"),
        ("a -apikey=abc", "a -apikey=<redacted>"),
        ("PASSWORD:abc", "PASSWORD:<redacted>"),
        ("secret=abc", "secret=<redacted>"),
        ("https://me:pw@h.test/p", "https://<redacted>@h.test/p"),
        ("https://h.test/p?sig=abc", "https://h.test/p?<redacted>"),
        ("run aB3aB3aB3aB3aB3aB3aB3aB3aB3aB3aB3", "run <redacted>"),
    ];
    for (input, expected) in cases {
        assert_eq!(redact(input), expected, "{input}");
    }
}

#[test]
fn ordinary_command_lines_are_left_alone() {
    for text in [
        r"C:\Program Files\App\app.exe --minimized",
        "/usr/bin/backup --keyfile /etc/backup.conf",
        "{8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c}",
        "sort key then value",
        "https://example.test/path#frag",
        "  double  spaced  ",
        "",
    ] {
        assert_eq!(redact(text), text);
    }
}

#[test]
fn findings_scrub_subject_and_detail_on_creation() {
    let f = Finding::new("t", Severity::Info, "password=abc", "token=def");
    assert_eq!(
        (f.subject.as_str(), f.detail.as_str()),
        ("password=<redacted>", "token=<redacted>")
    );
}
