//! Browser parser tests on hand-made fixtures. 2026-12-31 (Claude).
use glorfindel_checks::browsers::*;
use glorfindel_checks::report::Severity;
use serde_json::json;

fn settings(v: serde_json::Value) -> Vec<String> {
    chromium_settings("Chrome/Default", &v.to_string())
        .unwrap()
        .into_iter()
        .map(|f| f.detail)
        .collect()
}

#[test]
fn host_parsing_handles_ports_credentials_and_tricks() {
    let cases = [
        ("https://WWW.Google.COM./x", Some("www.google.com")),
        ("http://user:pw@evil.test:81/", Some("evil.test")),
        ("https://google.com@evil.test", Some("evil.test")),
        (r"https://evil.test\@google.com", Some("evil.test")),
        ("https://evil.test?u=https://google.com", Some("evil.test")),
        ("{google:baseURL}search?q=x", Some("google.com")),
        ("file:///etc/passwd", None),
        ("not a url", None),
    ];
    for (url, host) in cases {
        assert_eq!(host_of(url).as_deref(), host, "{url}");
    }
}

#[test]
fn trust_is_by_whole_labels_only() {
    for good in [
        "https://duckduckgo.com/",
        "https://search.brave.com/x",
        "https://uk.yahoo.com",
    ] {
        assert!(is_trusted(good), "{good}");
    }
    for bad in [
        "https://google.com.evil.test",
        "https://notbing.com",
        "https://brave.com",
        "junk",
    ] {
        assert!(!is_trusted(bad), "{bad}");
    }
}

#[test]
fn hijacked_search_home_startup_and_proxy_are_all_reported() {
    let found = settings(json!({
        "default_search_provider_data": {"template_url_data": {"url": "https://s.evil.test/q"}},
        "homepage": "http://home.evil.test/",
        "session": {"restore_on_startup": 4, "startup_urls": ["https://google.com", "https://ads.test"]},
        "proxy": {"mode": "pac_script", "pac_url": "http://p.test/a.pac"}
    }));
    assert_eq!(found.len(), 4, "{found:?}");
    assert!(found[0].starts_with("search engine is https://s.evil.test"));
    assert!(found[2].contains("startup page is https://ads.test"));
    assert!(found[3].contains("a.pac"));
}

#[test]
fn normal_settings_produce_nothing() {
    let found = settings(json!({
        "default_search_provider": {"search_url": "{google:baseURL}search?q={searchTerms}"},
        "homepage": "http://evil.test/", "homepage_is_newtabpage": true,
        "session": {"restore_on_startup": 1, "startup_urls": ["https://ads.test"]},
        "proxy": {"mode": "system"}
    }));
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn internal_pages_and_empty_values_are_ignored() {
    assert!(settings(json!({"homepage": "chrome://newtab/"})).is_empty());
    assert!(settings(json!({"homepage": ""})).is_empty());
    assert!(settings(json!({})).is_empty());
}

#[test]
fn a_fixed_proxy_without_a_server_is_still_reported() {
    let found = settings(json!({"proxy": {"mode": "fixed_servers"}}));
    assert_eq!(found, ["browser proxy is unspecified"]);
}

#[test]
fn broken_preferences_are_an_error_not_a_clean_bill() {
    assert!(chromium_settings("p", "{").is_err());
    assert!(chromium_extensions("{").is_err());
    assert!(firefox_extensions("[").is_err());
}

fn chromium() -> Vec<Extension> {
    chromium_extensions(
        &json!({"extensions": {"settings": {
            "store": {"location": 1, "manifest": {"name": "Store", "version": "1",
                      "permissions": ["tabs"], "host_permissions": ["<all_urls>"]}},
            "component": {"location": 5, "manifest": {"name": "PDF"}},
            "extcomponent": {"location": 10},
            "external": {"location": 2},
            "registry": {"location": 3},
            "unpacked": {"location": 4, "path": "C:\\dev\\thing"},
            "policy": {"location": 7},
            "stub": {"state": 0}
        }}})
        .to_string(),
    )
    .unwrap()
}

fn by_id<'a>(list: &'a [Extension], id: &str) -> &'a Extension {
    list.iter()
        .find(|e| e.id == id)
        .unwrap_or_else(|| panic!("missing {id}"))
}

#[test]
fn component_extensions_and_stubs_are_left_out() {
    let list = chromium();
    assert_eq!(list.len(), 5, "{list:?}");
    assert!(
        list.iter()
            .all(|e| !["component", "extcomponent", "stub"].contains(&e.id.as_str()))
    );
}

#[test]
fn install_source_is_explained() {
    let list = chromium();
    assert_eq!(by_id(&list, "store").sideloaded, None);
    for (id, word) in [
        ("external", "another program"),
        ("registry", "registry"),
        ("unpacked", "unpacked"),
        ("policy", "policy"),
    ] {
        assert!(
            by_id(&list, id).sideloaded.as_ref().unwrap().contains(word),
            "{id}"
        );
    }
}

#[test]
fn permissions_and_names_are_collected() {
    let list = chromium();
    assert_eq!(by_id(&list, "store").permissions, ["<all_urls>", "tabs"]);
    assert_eq!(by_id(&list, "unpacked").name, "C:\\dev\\thing");
}

#[test]
fn preferences_without_extensions_yield_an_empty_list() {
    assert!(chromium_extensions("{}").unwrap().is_empty());
    assert!(firefox_extensions("{}").unwrap().is_empty());
}

#[test]
fn firefox_keeps_user_extensions_only() {
    let list = firefox_extensions(
        &json!({"addons": [
            {"type": "extension", "id": "a@x", "version": "2", "location": "app-profile",
             "signedState": 2, "defaultLocale": {"name": "A"},
             "userPermissions": {"permissions": ["proxy"], "origins": ["*://*/*"]}},
            {"type": "extension", "id": "u@x", "location": "app-profile", "signedState": 0},
            {"type": "theme", "id": "t@x"},
            {"type": "extension", "id": "b@x", "location": "app-builtin"},
            {"type": "extension", "id": "s@x", "location": "app-system-defaults"}
        ]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].permissions, ["proxy", "*://*/*"]);
    assert_eq!(list[0].sideloaded, None);
    assert!(list[1].sideloaded.as_ref().unwrap().contains("not signed"));
}

#[test]
fn extension_grades_cover_all_four_cases() {
    let mut ext = Extension {
        id: "ABC".into(),
        name: "n".into(),
        ..Default::default()
    };
    assert_eq!(judge_extension("p", &ext, &[]).severity, Severity::Info);
    assert_eq!(judge_extension("p", &ext, &[]).action, None);
    ext.permissions = vec!["webRequest".into(), "tabs".into()];
    let risky = judge_extension("p", &ext, &[]);
    assert_eq!(risky.severity, Severity::Review);
    assert!(risky.detail.contains("[webRequest]"));
    ext.sideloaded = Some("loaded unpacked".into());
    assert_eq!(judge_extension("p", &ext, &[]).severity, Severity::Warn);
    let bad = judge_extension("p", &ext, &["abc".to_string()]);
    assert!(bad.detail.contains("known-bad"));
    assert_eq!(bad.action.as_deref(), Some("Remove this extension"));
}

#[test]
fn prefs_lines_are_read_and_junk_is_skipped() {
    let prefs = firefox_prefs(
        "// comment\nuser_pref(\"a.b\", \"v\");\n  user_pref(\"c\", 2);\nuser_pref(broken\n",
    );
    assert_eq!(
        prefs,
        [
            ("a.b".to_string(), "v".to_string()),
            ("c".into(), "2".into())
        ]
    );
}

#[test]
fn firefox_hijacks_are_reported() {
    let prefs = r#"user_pref("browser.startup.homepage", "https://google.com|http://evil.test");
user_pref("keyword.URL", "http://k.test/?q=");
user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "10.0.0.9");
user_pref("network.proxy.autoconfig_url", "");"#;
    let found = firefox_settings("Firefox/x", prefs);
    assert_eq!(found.len(), 4, "{found:?}");
    assert!(found.iter().all(|f| f.severity == Severity::Warn));
}

#[test]
fn firefox_defaults_are_quiet() {
    let prefs = r#"user_pref("browser.startup.homepage", "about:home");
user_pref("network.proxy.type", 5);
user_pref("browser.newtab.url", "https://duckduckgo.com/");"#;
    assert!(firefox_settings("Firefox/x", prefs).is_empty());
}

#[test]
fn hosts_redirects_are_graded() {
    let found = hosts_file(
        "\u{feff}# header\n::1 localhost ip6-loopback\n0.0.0.0 ads.tracker.test\n\
         127.0.0.1 update.microsoft.com\n203.0.113.5 nas internal.test\n\n",
    );
    let got: Vec<_> = found
        .iter()
        .map(|f| (f.subject.as_str(), f.severity))
        .collect();
    assert_eq!(
        got,
        [
            ("update.microsoft.com", Severity::Warn),
            ("nas", Severity::Review),
            ("internal.test", Severity::Review)
        ]
    );
}

#[test]
fn windows_policies_and_proxy_are_graded() {
    let found = windows_redirects(
        &json!([
            {"source": r"HKLM\Software\Policies\Google\Chrome", "name": "DefaultSearchProviderSearchURL", "value": "http://s.test"},
            {"source": r"HKLM\...\Edge", "name": "MetricsReportingEnabled", "value": "0"},
            {"source": r"HKCU\...\Chrome\ExtensionInstallForcelist", "name": "1", "value": "abc"},
            {"source": "Windows proxy", "name": "ProxyEnable", "value": "1"},
            {"source": "Windows proxy", "name": "ProxyServer", "value": "127.0.0.1:8080"}
        ])
        .to_string(),
    )
    .unwrap();
    let severities: Vec<_> = found.iter().map(|f| f.severity).collect();
    assert_eq!(
        severities,
        [
            Severity::Warn,
            Severity::Review,
            Severity::Warn,
            Severity::Warn
        ]
    );
}

#[test]
fn a_disabled_windows_proxy_is_quiet_but_a_pac_url_is_not() {
    let off = json!([{"source": "w", "name": "ProxyEnable", "value": "0"},
                     {"source": "w", "name": "ProxyServer", "value": "x:1"}]);
    assert!(windows_redirects(&off.to_string()).unwrap().is_empty());
    let pac = json!({"source": "w", "name": "AutoConfigURL", "value": "http://p.test/a"});
    assert_eq!(windows_redirects(&pac.to_string()).unwrap().len(), 1);
    assert!(windows_redirects("nope").is_err());
}

#[test]
fn content_scripts_and_granted_permissions_count() {
    let list = chromium_extensions(
        &json!({"extensions": {"settings": {
            "a": {"location": 1, "manifest": {"name": "A",
                  "content_scripts": [{"matches": ["<all_urls>"]}, {"js": ["x.js"]}]}},
            "b": {"location": 4, "path": "p",
                  "active_permissions": {"api": ["proxy"], "explicit_host": ["*://*/*"]},
                  "granted_permissions": {"api": ["proxy"], "scriptable_host": ["http://*/*"]}}
        }}})
        .to_string(),
    )
    .unwrap();
    assert_eq!(by_id(&list, "a").permissions, ["<all_urls>"]);
    assert_eq!(
        by_id(&list, "b").permissions,
        ["*://*/*", "http://*/*", "proxy"]
    );
    assert_eq!(
        judge_extension("p", by_id(&list, "a"), &[]).severity,
        Severity::Review
    );
}

#[test]
fn signed_firefox_addons_pushed_by_other_programs_are_flagged() {
    let list = firefox_extensions(
        &json!({"addons": [
            {"type": "extension", "id": "f", "signedState": 2, "foreignInstall": true},
            {"type": "extension", "id": "r", "signedState": 2, "location": "winreg-app-user"},
            {"type": "extension", "id": "ok", "signedState": 2, "foreignInstall": false}
        ]})
        .to_string(),
    )
    .unwrap();
    let flagged: Vec<_> = list.iter().map(|e| e.sideloaded.is_some()).collect();
    assert_eq!(flagged, [true, true, false]);
}
