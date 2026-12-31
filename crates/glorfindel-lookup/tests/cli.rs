//! Smoke tests for the binary. Nothing here touches the network or key store.

use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_glorfindel-lookup"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Run `check` in a scratch directory with every source switched off.
fn check_offline(extra: &str) -> (bool, String, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let off = "enabled = false\nlimit = { per_minute = 1, per_day = 1 }\n";
    let config = format!("{extra}\n[virustotal]\n{off}[circl]\n{off}[malwarebazaar]\n{off}");
    std::fs::write(dir.path().join("lookup.toml"), config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_glorfindel-lookup"))
        .args(["check", &"a".repeat(64)])
        .current_dir(dir.path())
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (
        out.status.success(),
        text(&out.stdout),
        text(&out.stderr),
        dir,
    )
}

#[test]
fn asking_nobody_is_unknown_and_incomplete() {
    let (ok, out, _, dir) = check_offline("");
    assert!(ok);
    assert!(out.contains("verdict: Unknown (incomplete)"), "{out}");
    assert!(dir.path().join("lookup-requests.jsonl").exists());
}

#[test]
fn invalid_config_stops_before_any_lookup() {
    let (ok, out, err, _dir) = check_offline("malicious_treshold = 1");
    assert!(!ok && out.is_empty());
    assert!(err.contains("invalid config"), "{err}");
}

#[test]
fn missing_nsrl_database_is_reported() {
    let (ok, _, err, _dir) = check_offline("nsrl_database = \"absent.db\"");
    let expected = if cfg!(feature = "nsrl") {
        "transport"
    } else {
        "no nsrl support"
    };
    assert!(!ok && err.contains(expected), "{err}");
}

#[test]
fn scan_without_clamav_or_file_fails_cleanly() {
    let (ok, err) = run(&["scan", "no-such-file"]);
    assert!(!ok && !err.is_empty());
}

#[test]
fn no_arguments_prints_usage() {
    let (ok, err) = run(&[]);
    assert!(!ok && err.contains("usage:"));
}

#[test]
fn bad_hash_is_refused() {
    let (ok, err) = run(&["check", "nope"]);
    assert!(!ok && err.contains("hex"));
}

#[test]
fn unknown_key_name_is_refused() {
    let (ok, err) = run(&["set-key", "circl"]);
    assert!(!ok && err.contains("usage:"));
}
