//! Firewall and power-plan tests. 2026-12-31 (Claude).
mod common;
use common::{Fake, scratch};
use glorfindel_checks::firewall::*;
use glorfindel_checks::power::*;
use glorfindel_checks::report::Severity;

const BALANCED: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";

fn scheme(guid: &str) -> String {
    format!("Power Scheme GUID: {guid}  (Name)\r\n")
}

#[test]
fn firewall_profiles_are_graded() {
    let json = r#"[
      {"name":"Domain","enabled":"True","inbound":"Block","outbound":"Allow","logblocked":"True"},
      {"name":"Private","enabled":"True","inbound":"Allow","outbound":"Allow","logblocked":"False"},
      {"name":"Public","enabled":"False","inbound":"Block","outbound":"Allow","logblocked":"True"}]"#;
    let found = windows_profiles(json).unwrap();
    let got: Vec<_> = found
        .iter()
        .map(|f| (f.subject.as_str(), f.severity))
        .collect();
    assert_eq!(
        got,
        [
            ("Domain", Severity::Info),
            ("Private", Severity::Warn),
            ("Private", Severity::Review),
            ("Public", Severity::Warn)
        ]
    );
}

#[test]
fn no_profiles_is_an_error_not_a_pass() {
    assert!(windows_profiles("[]").is_err());
    assert!(windows_profiles("x").is_err());
}

#[test]
fn windows_connections_have_a_direction() {
    let json = r#"[{"state":"Listen","local":"0.0.0.0:445","remote":"0.0.0.0:0","process":"System"},
                   {"state":"Established","local":"10.0.0.2:5000","remote":"1.2.3.4:443","process":null}]"#;
    let list = windows_connections(json).unwrap();
    assert_eq!((list[0].direction, list[0].remote.as_str()), ("in", ""));
    assert_eq!(
        (list[1].direction, list[1].remote.as_str()),
        ("out", "1.2.3.4:443")
    );
    assert!(windows_connections("x").is_err());
}

#[test]
fn ss_output_is_parsed() {
    let text = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n\
                tcp ESTAB 0 0 10.0.0.2:5 1.2.3.4:443\n\
                udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\nshort line\n";
    let list = ss(text);
    assert_eq!(list.len(), 3);
    assert_eq!(
        (list[0].direction, list[0].process.as_str()),
        ("in", "sshd")
    );
    assert_eq!(
        (list[1].direction, list[1].remote.as_str()),
        ("out", "1.2.3.4:443")
    );
    assert_eq!(list[2].direction, "in");
}

#[test]
fn only_network_reachable_listeners_need_review() {
    let make = |direction, local: &str| Connection {
        direction,
        local: local.into(),
        remote: String::new(),
        process: String::new(),
    };
    let found = judge_connections(&[
        make("in", "0.0.0.0:22"),
        make("in", "[::]:22"),
        make("in", "udp 0.0.0.0:53"),
        make("in", "127.0.0.1:1"),
        make("in", "[::1]:1"),
        make("in", "::1:80"),
        make("in", "udp 127.0.0.1:9"),
        make("out", "10.0.0.2:5"),
    ]);
    let review: Vec<_> = found
        .iter()
        .filter(|f| f.severity == Severity::Review)
        .collect();
    assert_eq!(found.len(), 6);
    assert_eq!(review.len(), 1, "one item per program");
    assert_eq!(review[0].subject, "unknown process");
    assert_eq!(
        review[0].detail,
        "listening on 0.0.0.0:22, [::]:22, udp 0.0.0.0:53"
    );
}

#[test]
fn firewall_log_is_counted_by_header_columns() {
    let log = "#Version: 1.5\n#Fields: date action protocol dst-port path\n\n\
               d DROP TCP 445 RECEIVE\nd DROP TCP 445 RECEIVE\nd ALLOW UDP 53 SEND\nbroken\n";
    let t = parse_log(log);
    assert_eq!(t.counts["RECEIVE DROP TCP 445"], 2);
    assert_eq!(t.counts["SEND ALLOW UDP 53"], 1);
    assert_eq!(t.bad_lines, 1);
    assert_eq!(parse_log("no header\n").bad_lines, 1);
}

#[test]
fn linux_and_mac_firewall_states() {
    assert_eq!(ufw_status("Status: active\n").severity, Severity::Info);
    assert_eq!(ufw_status("Status: inactive\n").severity, Severity::Warn);
    assert_eq!(
        mac_firewall("Firewall is enabled. (State = 1)").severity,
        Severity::Info
    );
    assert_eq!(
        mac_firewall("Firewall is disabled. (State = 0)").severity,
        Severity::Warn
    );
}

#[test]
fn scheme_parsing_ignores_language_and_rejects_noise() {
    let german = format!("GUID des Energieschemas: {BALANCED}  (Ausbalanciert)");
    assert_eq!(parse_scheme(&german).as_deref(), Some(BALANCED));
    assert_eq!(
        parse_scheme(&BALANCED.to_uppercase()).as_deref(),
        Some(BALANCED)
    );
    assert_eq!(parse_scheme("no guid here 12345678-1234"), None);
}

#[test]
fn check_grades_the_active_plan() {
    for (guid, severity) in [
        (HIGH_PERFORMANCE, Severity::Info),
        (ULTIMATE, Severity::Info),
        (BALANCED, Severity::Review),
    ] {
        let out = scheme(guid);
        let fake = Fake::new(&[("/getactivescheme", Ok(out.as_str()))]);
        assert_eq!(check(&fake).unwrap().severity, severity);
    }
    assert!(check(&Fake::new(&[("/getactivescheme", Ok("garbage"))])).is_err());
}

#[test]
fn switching_saves_the_old_plan_and_restore_returns_to_it() {
    let state = scratch("roundtrip").join("plan");
    let out = scheme(BALANCED);
    let fake = Fake::new(&[
        ("/getactivescheme", Ok(out.as_str())),
        ("/setactive", Ok("")),
    ]);
    set_high_performance(&fake, &state).unwrap();
    assert_eq!(std::fs::read_to_string(&state).unwrap(), BALANCED);
    restore(&fake, &state).unwrap();
    assert!(!state.exists());
    assert!(
        fake.calls
            .borrow()
            .last()
            .unwrap()
            .ends_with(&format!("/setactive {BALANCED}"))
    );
}

#[test]
fn an_existing_save_is_never_overwritten() {
    let state = scratch("keep").join("plan");
    let original = "a1841308-3541-4fab-bc81-f71556f20b4a";
    std::fs::write(&state, original).unwrap();
    let out = scheme(BALANCED);
    let fake = Fake::new(&[
        ("/getactivescheme", Ok(out.as_str())),
        ("/setactive", Ok("")),
    ]);
    set_high_performance(&fake, &state).unwrap();
    assert_eq!(std::fs::read_to_string(&state).unwrap(), original);
}

#[test]
fn already_fast_means_no_change_and_no_file() {
    let state = scratch("noop").join("plan");
    let out = scheme(HIGH_PERFORMANCE);
    let fake = Fake::new(&[("/getactivescheme", Ok(out.as_str()))]);
    assert!(
        set_high_performance(&fake, &state)
            .unwrap()
            .contains("nothing changed")
    );
    assert!(!state.exists());
    assert_eq!(fake.calls.borrow().len(), 1);
}

#[test]
fn a_failed_switch_leaves_no_stale_save() {
    let state = scratch("fail").join("plan");
    let out = scheme(BALANCED);
    let fake = Fake::new(&[
        ("/getactivescheme", Ok(out.as_str())),
        ("/setactive", Err("denied")),
    ]);
    let error = set_high_performance(&fake, &state).unwrap_err();
    assert!(error.contains("denied") && error.contains("Best performance"));
    assert!(!state.exists());
}

#[test]
fn an_unwritable_save_stops_the_switch() {
    let state = scratch("unwritable").join("missing-dir").join("plan");
    let out = scheme(BALANCED);
    let fake = Fake::new(&[
        ("/getactivescheme", Ok(out.as_str())),
        ("/setactive", Ok("")),
    ]);
    assert!(set_high_performance(&fake, &state).is_err());
    assert!(!fake.calls.borrow().iter().any(|c| c.contains("/setactive")));
}

#[test]
fn a_tampered_or_missing_save_runs_nothing() {
    let state = scratch("tamper").join("plan");
    let fake = Fake::default();
    assert!(restore(&fake, &state).is_err());
    std::fs::write(&state, "x & calc.exe").unwrap();
    assert!(restore(&fake, &state).unwrap_err().contains("GUID"));
    assert!(fake.calls.borrow().is_empty());
    assert!(state.exists());
}
