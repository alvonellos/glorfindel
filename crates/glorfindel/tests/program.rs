//! Runs the real `glorfindel` program without `--data-dir`.
//! 2026-12-31 (Claude, for alvonellos): most tests name a data folder, so this
//! one checks the folder a person gets by default.

use std::path::Path;
use std::process::Command;

fn glorfindel(home: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_glorfindel"))
        .args(args)
        .env_remove("GLORFINDEL_DATA")
        .env("HOME", home)
        .env("XDG_DATA_HOME", home)
        .env("LOCALAPPDATA", home)
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    (output.status.code(), String::from_utf8(text).unwrap())
}

#[test]
fn settings_and_records_go_to_the_usual_folder() {
    let home = tempfile::tempdir().unwrap();
    let folder = if cfg!(target_os = "macos") {
        home.path().join("Library/Application Support/glorfindel")
    } else {
        home.path().join("glorfindel")
    };
    let (code, text) = glorfindel(home.path(), &["config", "--write"]);
    assert_eq!(code, Some(0), "{text}");
    assert!(folder.join("glorfindel.toml").is_file());
    // Keep the scan away from the real computer's programs.
    let only_asked = "discover = false\nhot_folders = []\nexclude = []";
    std::fs::write(folder.join("glorfindel.toml"), only_asked).unwrap();

    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("a.txt"), "abc").unwrap();
    let (code, text) = glorfindel(home.path(), &["scan", files.path().to_str().unwrap()]);
    assert_eq!(code, Some(0), "{text}");
    let (code, text) = glorfindel(home.path(), &["verify"]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("The ledger is intact."), "{text}");
    let (code, text) = glorfindel(home.path(), &["detections"]);
    assert_eq!(code, Some(0), "{text}");
}

#[test]
fn uploading_needs_a_person_at_a_terminal() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("tool.sh");
    std::fs::write(&file, "echo hi\n").unwrap();
    let (code, text) = glorfindel(home.path(), &["upload", file.to_str().unwrap()]);
    assert_ne!(code, Some(0));
    assert!(text.contains("only works when a person runs it"), "{text}");
}
