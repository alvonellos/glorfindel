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
    let (code, stdout, _) = run(&["--once"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("glorfindel"));
    assert!(stdout.contains("finished"));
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
