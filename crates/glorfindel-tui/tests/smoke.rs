//! Runs the real binary, without needing a terminal.

use std::process::Command;

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_glorfindel-tui"))
        .args(args)
        .output()
        .expect("run binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn once_prints_a_frame() {
    let (code, stdout, _) = run(&["--demo", "--once"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("glorfindel"));
    assert!(stdout.contains("Finished"));
    assert_eq!(stdout.lines().count(), 30);
}

#[test]
fn help_and_bad_arguments() {
    let (code, stdout, _) = run(&["--help"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("usage:"));
    let (code, _, stderr) = run(&["--nope"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("usage:"));
}

#[test]
fn a_missing_token_explains_what_to_do() {
    let (code, _, stderr) = run(&["--token-file", "/no/such/token"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("--demo"), "{stderr}");
}

#[test]
fn refuses_to_send_the_token_to_another_computer() {
    let (code, _, stderr) = run(&["--addr", "10.0.0.5:7878"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("on this computer"), "{stderr}");
}

#[test]
fn the_mock_server_fills_the_screen_over_the_real_api() {
    let (code, stdout, stderr) = run(&["--mock", "--once"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout.lines().count(), 30);
}
