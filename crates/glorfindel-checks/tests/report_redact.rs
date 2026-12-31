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

// 2026-12-31: one test per leak found by the security audit.
fn gone(input: &str, secret: &str) {
    let out = redact(input);
    assert!(!out.contains(secret), "{input} -> {out}");
    assert!(out.contains("<redacted>"), "{input} -> {out}");
}

#[test]
fn prefixed_secret_flags_are_caught() {
    gone("app --client-secret=Xy9zz", "Xy9zz");
    gone("app --access-token Xy9zz go", "Xy9zz");
}

#[test]
fn bearer_and_basic_headers_are_caught() {
    gone(r#"curl -H "Authorization: Bearer Xy9zz" u"#, "Xy9zz");
    gone("curl -H Authorization: Basic dXNlcjpwdw==", "dXNlcjpwdw");
}

#[test]
fn environment_style_names_are_caught() {
    gone("AWS_SECRET_ACCESS_KEY=Xy9zz app", "Xy9zz");
    gone("set DB_PASSWORD=Xy9zz", "Xy9zz");
}

#[test]
fn positional_passwords_are_caught() {
    gone(r"net use z: \\srv\share /user:bob hunter2", "hunter2");
    gone(
        r"net use \\srv\share /user:corp\bob hunter2 /persistent:no",
        "hunter2",
    );
    gone("net user bob hunter2 /add", "hunter2");
}

#[test]
fn quoted_passwords_with_spaces_leave_nothing_behind() {
    for input in [
        r#"a --password "correct horse" b"#,
        r#"a --password="correct horse" b"#,
        "a /pwd 'correct horse' b",
    ] {
        gone(input, "horse");
        gone(input, "correct");
        assert!(redact(input).ends_with(" b"), "{}", redact(input));
    }
}

#[test]
fn second_review_leaks_stay_fixed() {
    for (input, secret) in [
        (r"net use z: \\s\sh hunter2 /user:bob", "hunter2"),
        ("curl -u admin:hunter2 https://h.test", "hunter2"),
        ("mysql -uroot -phunter2 db", "hunter2"),
        ("sshpass -p hunter2 ssh h", "hunter2"),
        ("curl -H Authorization: token zz81hunter", "zz81hunter"),
        ("git clone ghp_abcdefgh12345678", "ghp_abc"),
        ("app eyJhbGci.eyJzdWIi.c2lnbmF0", "eyJzdWIi"),
        ("app Server=x;Password=hunter2;Timeout=1", "hunter2"),
        (
            "open https://h.test/cb#access_token=zz81hunter",
            "zz81hunter",
        ),
        ("app\t--password\thunter2", "hunter2"),
        (r#"app "--password=two words" x"#, "words"),
    ] {
        gone(input, secret);
    }
}

/// 2026-12-31, Claude: from the code review of pull request 3. A quoted secret
/// may contain the characters that otherwise separate settings.
#[test]
fn separators_inside_a_quoted_secret_do_not_end_it() {
    for (input, shown) in [
        (r#"app --password="one;two three" go"#, " go"),
        (r#"app "--password=one;two three" go"#, " go"),
        // The rest of the word that closes the quote is hidden as well.
        (r#"app Server=x;Password="one two";Timeout=1 go"#, " go"),
        (r#"app Server=x;Password="one;two";Timeout=1"#, ";Timeout=1"),
        (r#"app "Data Source=x;Password=one two" go"#, " go"),
        (r#"app Server=x;Password='one&two three' go"#, " go"),
    ] {
        gone(input, "one");
        gone(input, "two");
        gone(input, "three");
        let text = redact(input);
        assert!(text.ends_with(shown), "{input} became {text}");
    }
}
