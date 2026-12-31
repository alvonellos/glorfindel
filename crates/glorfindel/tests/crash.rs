//! Runs the real program as a separate process and kills it mid-scan.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn glorfindel(data: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_glorfindel"));
    command.arg("--data-dir").arg(data);
    command
}

fn output(command: &mut Command) -> (Output, String) {
    let output = command.output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    (output, text)
}

fn root(text: &str) -> &str {
    let line = text.lines().find(|l| l.starts_with("merkle root"));
    line.expect(text).split_whitespace().last().unwrap()
}

#[test]
fn a_killed_scan_ends_with_the_same_result_as_an_undisturbed_one() {
    let work = tempfile::tempdir().unwrap();
    let files = work.path().join("files");
    for i in 0..1500u32 {
        let folder = files.join((i % 40).to_string());
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(
            folder.join(format!("{i}.bin")),
            i.to_le_bytes().repeat(5000),
        )
        .unwrap();
    }
    let settings = "discover = false\nhot_folders = []\nexclude = []\nworkers = 2";
    let (calm, rough) = (work.path().join("calm"), work.path().join("rough"));
    for data in [&calm, &rough] {
        std::fs::create_dir_all(data).unwrap();
        std::fs::write(data.join("glorfindel.toml"), settings).unwrap();
    }
    let (done, text) = output(glorfindel(&calm).arg("scan").arg(&files));
    assert!(done.status.success());
    let expected = root(&text).to_owned();

    // Kill it a little later each time, so that the kills land in different places.
    let started = Instant::now();
    let mut kills = 0;
    for wait in (20..).step_by(35) {
        assert!(
            started.elapsed() < Duration::from_secs(300),
            "never finished"
        );
        let mut child = glorfindel(&rough)
            .arg("scan")
            .arg(&files)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(wait));
        if child
            .try_wait()
            .unwrap()
            .is_some_and(|status| status.success())
        {
            break;
        }
        child.kill().unwrap();
        child.wait().unwrap();
        kills += 1;
    }
    assert!(kills > 0, "the scan was too quick to interrupt");
    let (verified, _) = output(glorfindel(&rough).arg("verify"));
    assert!(verified.status.success());
    let (_, status) = output(glorfindel(&rough).arg("status"));
    assert_eq!(root(&status), expected, "after {kills} kills");
}

#[test]
fn exit_codes() {
    let data = tempfile::tempdir().unwrap();
    let code = |args: &[&str]| {
        glorfindel(data.path())
            .args(args)
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(code(&["status"]), Some(0));
    assert_eq!(code(&["search", "nothing"]), Some(1));
    assert_eq!(code(&["scan", "/no/such/folder"]), Some(2));
    assert_eq!(code(&["--version"]), Some(0));
}
