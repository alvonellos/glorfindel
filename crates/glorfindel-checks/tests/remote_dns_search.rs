//! Remote access tools, DNS, Firefox search, Safari and power boost. 2026-12-31 (Claude).
mod common;
use common::{Fake, scratch};
use glorfindel_checks::browsers::{chromium_doh, firefox_search, safari_extensions};
use glorfindel_checks::dns;
use glorfindel_checks::power::{self, HIGH_PERFORMANCE, POWER_SAVER};
use glorfindel_checks::remote::{identify, judge, program_of};
use glorfindel_checks::report::Severity;
use serde_json::json;

#[test]
fn known_tools_are_recognised_by_their_real_names() {
    for (text, tool) in [
        ("AnyDesk.exe", "AnyDesk"),
        ("TeamViewer 15", "TeamViewer"),
        ("tv_w32", "TeamViewer"),
        (
            r"C:\Program Files (x86)\ScreenConnect Client (ab12)\ScreenConnect.ClientService.exe",
            "ScreenConnect / ConnectWise",
        ),
        ("remoting_host", "Chrome Remote Desktop"),
        ("Chrome Remote Desktop Host", "Chrome Remote Desktop"),
        ("SRService", "Splashtop"),
        ("tvnserver", "VNC"),
        ("AteraAgent", "Atera"),
        ("client32.exe", "NetSupport"),
        ("ZA_Connect.exe", "Zoho Assist"),
    ] {
        assert_eq!(identify(text), Some(tool), "{text}");
    }
}

#[test]
fn look_alike_names_are_not_reported() {
    for text in [
        "Syncrosoft License Control",
        "chrome.exe",
        "Remote Procedure Call",
        "",
        "sshd",
    ] {
        assert_eq!(identify(text), None, "{text}");
    }
}

#[test]
fn only_the_program_is_matched_not_its_arguments() {
    let command = r#""C:\Program Files\Google\chrome.exe" https://teamviewer.com"#;
    assert_eq!(identify(program_of(command)), None);
    assert_eq!(program_of("  "), "");
    assert_eq!(program_of("\"unterminated"), "unterminated");
}

#[test]
fn one_finding_per_tool_lists_each_place_once() {
    let seen = |p: &str, t: &str| (p.to_string(), t.to_string());
    let found = judge(&[
        seen("running", "AnyDesk"),
        seen("installed", "AnyDesk"),
        seen("running", "AnyDesk"),
        seen("running", "notepad"),
    ]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Review);
    assert_eq!(found[0].detail, "running: AnyDesk; installed: AnyDesk");
    assert!(found[0].action.as_ref().unwrap().contains("uninstall"));
}

#[test]
fn resolvers_are_graded() {
    for (server, severity) in [
        ("1.1.1.1", Severity::Info),
        ("192.168.0.1", Severity::Info),
        ("100.100.100.100", Severity::Info),
        ("fe80::1%12", Severity::Info),
        ("fd00::53", Severity::Info),
        ("2606:4700:4700:0:0:0:0:1111", Severity::Info),
        ("203.0.113.66", Severity::Review),
        ("2001:db8::1", Severity::Review),
        ("nonsense", Severity::Review),
    ] {
        assert_eq!(
            dns::judge_server("e", server).unwrap().severity,
            severity,
            "{server}"
        );
    }
    assert!(dns::judge_server("e", "fec0:0:0:ffff::1").is_none());
}

#[test]
fn each_platform_format_is_read() {
    let windows = dns::windows(r#"{"adapter":"Wi-Fi","server":"203.0.113.9"}"#).unwrap();
    assert_eq!(windows[0].subject, "Wi-Fi uses 203.0.113.9");
    assert!(dns::windows("x").is_err());
    let mac = "resolver #1\n  nameserver[0] : 8.8.8.8\nresolver #2\n  nameserver[0] : 8.8.8.8\n  nameserver[1] : 203.0.113.1\n";
    assert_eq!(dns::scutil(mac).len(), 2);
}

#[test]
fn custom_secure_dns_is_reported() {
    let state = json!({"dns_over_https": {"templates": "https://dns.google/dns-query https://evil.test/q"}});
    let found = chromium_doh("Chrome", &state.to_string()).unwrap();
    assert_eq!(found.len(), 1);
    assert!(found[0].detail.contains("evil.test"));
    assert!(chromium_doh("Chrome", "{}").unwrap().is_empty());
    assert!(chromium_doh("Chrome", "{").is_err());
}

fn mozlz4(value: serde_json::Value) -> Vec<u8> {
    let raw = value.to_string().into_bytes();
    let mut out = b"mozLz40\0".to_vec();
    out.extend((raw.len() as u32).to_le_bytes());
    out.extend(lz4_flex::block::compress(&raw));
    out
}

#[test]
fn a_replaced_firefox_search_engine_is_reported() {
    let file = mozlz4(json!({
        "metaData": {"defaultEngineId": "x1"},
        "engines": [{"id": "x1", "_name": "Fast Search", "_urls": [{"template": "https://fast.evil.test/?q={searchTerms}"}]}]
    }));
    let found = firefox_search("Firefox/p", &file).unwrap();
    assert_eq!(found.len(), 1);
    assert!(found[0].detail.contains("Fast Search"));
}

#[test]
fn built_in_trusted_and_unchanged_engines_are_quiet() {
    for value in [
        json!({"metaData": {}, "engines": []}),
        json!({"metaData": {"defaultEngineId": "g"}, "engines": [{"id": "g", "_isAppProvided": true}]}),
        json!({"metaData": {"current": "DDG"}, "engines": [{"_name": "DDG", "_urls": [{"template": "https://duckduckgo.com/?q="}]}]}),
        json!({"metaData": {"defaultEngineId": "gone"}, "engines": []}),
    ] {
        assert!(
            firefox_search("p", &mozlz4(value.clone()))
                .unwrap()
                .is_empty(),
            "{value}"
        );
    }
}

#[test]
fn damaged_or_oversized_search_files_are_errors() {
    let mut huge = b"mozLz40\0".to_vec();
    huge.extend(u32::MAX.to_le_bytes());
    for bytes in [
        &b"junk"[..],
        b"mozLz40\0ab",
        &huge,
        b"mozLz40\0\x10\0\0\0\xff\xff",
    ] {
        assert!(firefox_search("p", bytes).is_err(), "{bytes:?}");
    }
}

#[test]
fn safari_extensions_are_listed_without_apples_own() {
    let listing = "+    com.vendor.shop.Extension(2.1)\n-    org.other.ext(1)\n     com.apple.reader(1)\n\
                   Path = /Applications/x.app\n(3 plug-ins)\n";
    let subjects: Vec<String> = safari_extensions(listing)
        .into_iter()
        .map(|f| f.subject)
        .collect();
    assert_eq!(
        subjects,
        ["Safari: com.vendor.shop.Extension", "Safari: org.other.ext"]
    );
}

#[test]
fn boosting_switches_for_the_work_and_switches_back() {
    let state = scratch("boost").join("plan");
    let out = format!("GUID: {POWER_SAVER}");
    let fake = Fake::new(&[
        ("/getactivescheme", Ok(out.as_str())),
        ("/setactive", Ok("")),
    ]);
    let mut log = Vec::new();
    let during = power::boosted(&fake, &state, &mut log, || state.exists());
    assert!(during && !state.exists());
    let calls = fake.calls.borrow();
    assert!(
        calls[1].ends_with(HIGH_PERFORMANCE) && calls[2].ends_with(POWER_SAVER),
        "{calls:?}"
    );
}

#[test]
fn a_plan_that_cannot_change_still_runs_the_work_and_says_so() {
    let state = scratch("boost-fail").join("plan");
    let mut log = Vec::new();
    assert_eq!(power::boosted(&Fake::default(), &state, &mut log, || 7), 7);
    assert!(String::from_utf8(log).unwrap().contains("power:"));
}

#[test]
fn power_saver_is_a_warning() {
    let out = format!("GUID: {POWER_SAVER}");
    let fake = Fake::new(&[("/getactivescheme", Ok(out.as_str()))]);
    assert_eq!(power::check(&fake).unwrap().severity, Severity::Warn);
}
