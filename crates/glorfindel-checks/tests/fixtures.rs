//! Whole-file samples in each platform's real format. 2026-12-31 (Claude).
//! These are written by hand to match the documented formats; they are not
//! captures from a real machine.
use glorfindel_checks::report::{Report, Severity};
use glorfindel_checks::{browsers, firewall, power, startup};

const PREFERENCES: &str = include_str!("fixtures/Preferences.json");
const FIREWALL_LOG: &str = include_str!("fixtures/pfirewall.log");
const PLIST: &[u8] = include_bytes!("fixtures/com.example.updater.plist");
const POWERCFG: &str = include_str!("fixtures/powercfg.txt");

#[test]
fn a_hijacked_profile_reports_every_changed_setting() {
    let found = browsers::chromium_settings("Chrome/Default", PREFERENCES).unwrap();
    let details: Vec<&str> = found.iter().map(|f| f.detail.as_str()).collect();
    assert_eq!(
        details,
        [
            "search engine is https://find.hijack.test/s?<redacted>",
            "home page is http://start.hijack.test/?<redacted>",
            "startup page is http://offers.hijack.test/",
        ]
    );
    assert!(found.iter().all(|f| f.action.is_some()));
}

#[test]
fn the_same_profile_grades_its_extensions() {
    let list = browsers::chromium_extensions(PREFERENCES).unwrap();
    let graded: Vec<_> = list
        .iter()
        .map(|e| browsers::judge_extension("Chrome/Default", e, &[]))
        .collect();
    assert_eq!(graded.len(), 2, "the built-in viewer is not listed");
    assert_eq!(graded[0].severity, Severity::Review);
    assert!(graded[0].detail.contains("webRequest"));
    assert_eq!(graded[1].severity, Severity::Warn);
    assert!(graded[1].detail.contains("registry"));
}

#[test]
fn the_firewall_log_is_split_by_direction_and_port() {
    let traffic = firewall::parse_log(FIREWALL_LOG);
    let counts: Vec<(&str, u64)> = traffic
        .counts
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    assert_eq!(
        counts,
        [
            ("RECEIVE DROP ICMP -", 1),
            ("RECEIVE DROP TCP 445", 2),
            ("SEND ALLOW TCP 443", 1),
            ("SEND ALLOW UDP 53", 1),
        ]
    );
    assert_eq!(traffic.bad_lines, 0);
}

#[test]
fn a_downloading_launch_agent_becomes_a_warning() {
    let entry = startup::launch_plist("LaunchAgent", "com.example.updater.plist", PLIST)
        .unwrap()
        .unwrap();
    assert_eq!(entry.name, "com.example.updater");
    let found = startup::judge(&[entry]);
    assert_eq!(found[0].severity, Severity::Warn);
    assert!(found[0].detail.contains("pipes into a shell"));
    let mut report = Report::default();
    report.extend(found);
    assert!(report.to_markdown().contains("com.example.updater"));
}

#[test]
fn powercfg_output_gives_the_plan() {
    assert_eq!(
        power::parse_scheme(POWERCFG).as_deref(),
        Some("381b4222-f694-41f0-9685-ff5bb260df2e")
    );
}
