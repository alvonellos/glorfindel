//! Smoke tests on the real binary and the real machine. 2026-12-31 (Claude).
//! Nothing here changes power settings: only argument handling and read-only paths run.
use glorfindel_checks::collect::Os;
use glorfindel_checks::report::Report;
use glorfindel_checks::runner::{CommandRunner, SystemRunner};
use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_glorfindel-checks"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn help_succeeds_and_unknown_arguments_fail() {
    assert!(run(&["--help"]).status.success());
    let bad = run(&["--frobnicate"]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("usage:"));
}

#[test]
fn json_report_from_this_machine_parses() {
    let out = run(&["--json"]);
    assert!(out.status.success());
    serde_json::from_slice::<Report>(&out.stdout).unwrap();
}

#[test]
fn default_output_is_the_after_action_list() {
    let out = run(&[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("# After-actions"));
}

#[test]
fn current_os_matches_the_build_target() {
    let expected = if cfg!(windows) {
        Os::Windows
    } else if cfg!(target_os = "macos") {
        Os::Mac
    } else {
        Os::Linux
    };
    assert_eq!(Os::current(), expected);
}

#[test]
fn system_runner_reports_missing_programs_and_failures() {
    assert!(SystemRunner.run("glorfindel-no-such-program", &[]).is_err());
    assert!(
        SystemRunner
            .run("cargo", &["no-such-subcommand"])
            .unwrap_err()
            .contains("exited")
    );
    assert!(
        SystemRunner
            .run("cargo", &["--version"])
            .unwrap()
            .starts_with("cargo")
    );
}

#[test]
fn restore_without_a_saved_plan_fails_and_runs_nothing() {
    let home = std::env::temp_dir().join(format!("glorfindel-cli-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_glorfindel-checks"))
        .arg("--restore-power")
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no saved plan"));
}

#[test]
fn a_missing_home_directory_is_an_error_not_a_scan_of_nothing() {
    let out = Command::new(env!("CARGO_BIN_EXE_glorfindel-checks"))
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("is not set"));
}
