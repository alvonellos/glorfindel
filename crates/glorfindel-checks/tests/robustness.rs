//! Every parser reads files an attacker may control, so none may panic.
//! 2026-12-31 (Claude): deterministic mutation testing, no extra dependencies.
use glorfindel_checks::{browsers, firewall, power, redact, startup};

/// Realistic seeds, one per input format.
const SEEDS: &[&str] = &[
    r#"{"homepage":"http://a.test/","session":{"restore_on_startup":4,"startup_urls":["x://y"]}}"#,
    r#"{"extensions":{"settings":{"id":{"location":4,"path":"p","manifest":{"name":"n","permissions":["a"],"content_scripts":[{"matches":["<all_urls>"]}]}}}}}"#,
    r#"{"addons":[{"type":"extension","id":"a","signedState":-1,"userPermissions":{"origins":["x"]}}]}"#,
    r#"[{"source":"Run key","name":"n","command":"powershell -w h -enc AAA","value":"1"}]"#,
    "user_pref(\"browser.startup.homepage\", \"http://a.test|b\");\n",
    "\u{feff}10.0.0.1 google.com é\u{1F600} # c\n",
    "*/5 * * * * root /a\n@reboot\nX=1\n",
    "[Service]\nExecStart=/a\n",
    "#Fields: action protocol dst-port path\nDROP TCP 1 SEND\n",
    "tcp LISTEN 0 1 0.0.0.0:22 0.0.0.0:* users:((\"s\",pid=1,fd=3))",
    "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Équilibré)",
    "a --password p https://u:p@h/?q=é token= :// @ ? #",
    "<?xml version=\"1.0\"?><plist><dict><key>Program</key><string>/p</string></dict></plist>",
];

fn feed(input: &str) {
    let _ = browsers::chromium_settings("p", input);
    let _ = browsers::chromium_extensions(input);
    let _ = browsers::firefox_extensions(input);
    let _ = browsers::windows_redirects(input);
    let _ = browsers::firefox_settings("p", input);
    let _ = browsers::hosts_file(input);
    let _ = browsers::host_of(input);
    let _ = startup::suspicions(input);
    let _ = startup::windows_json(input).map(|e| startup::judge(&e));
    let _ = startup::crontab("c", input, true);
    let _ = startup::crontab("c", input, false);
    let _ = startup::unit_file("u", "n", input);
    let _ = startup::launch_plist("l", "n", input.as_bytes());
    let _ = firewall::windows_profiles(input);
    let _ = firewall::windows_connections(input).map(|c| firewall::judge_connections(&c));
    let _ = firewall::judge_connections(&firewall::ss(input));
    let _ = firewall::parse_log(input);
    let _ = power::parse_scheme(input);
    let _ = redact::redact(input);
}

#[test]
fn every_truncation_of_every_seed_is_survived() {
    for seed in SEEDS {
        for (end, _) in seed.char_indices() {
            feed(&seed[..end]);
            feed(&seed[end..]);
        }
        feed(seed);
    }
}

#[test]
fn random_mutations_are_survived() {
    let alphabet: Vec<char> = "{}[]\"':,;=@?#/\\|-. \n\t\0é\u{1F600}a9".chars().collect();
    // A fixed xorshift seed keeps any failure reproducible.
    let mut state: u64 = 0x2026_1231;
    let mut next = move |limit: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % limit.max(1) as u64) as usize
    };
    for round in 0..4000 {
        let mut chars: Vec<char> = SEEDS[round % SEEDS.len()].chars().collect();
        for _ in 0..1 + next(6) {
            let at = next(chars.len() + 1);
            match next(3) {
                0 => chars.insert(at, alphabet[next(alphabet.len())]),
                1 if at < chars.len() => chars[at] = alphabet[next(alphabet.len())],
                _ if at < chars.len() => {
                    chars.remove(at);
                }
                _ => {}
            }
        }
        feed(&chars.into_iter().collect::<String>());
    }
}

#[test]
fn deeply_nested_json_is_rejected_not_overflowed() {
    let deep = "[".repeat(100_000);
    assert!(startup::windows_json(&deep).is_err());
    assert!(browsers::chromium_settings("p", &deep).is_err());
}

#[test]
fn very_large_inputs_finish() {
    let hosts = "0.0.0.0 ads.example.test\n".repeat(50_000);
    assert!(browsers::hosts_file(&hosts).is_empty());
    assert_eq!(redact::redact(&"a ".repeat(100_000)).len(), 200_000);
}
