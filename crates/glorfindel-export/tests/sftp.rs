//! SFTP against a real OpenSSH `sftp-server`, when one is installed.
//!
//! A tiny wrapper stands in for `sftp`: it keeps our batch commands but talks
//! to the server program directly instead of through ssh and the network.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use glorfindel_export::*;

const SERVER: &str = "/usr/lib/openssh/sftp-server";

fn fake_sftp(dir: &Path, body: &str) -> PathBuf {
    let p = dir.join("sftp");
    fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn setup(body: &str) -> (tempfile::TempDir, PathBuf, Destination) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("live.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE t(x);")
        .unwrap();
    fs::create_dir(dir.path().join("remote")).unwrap();
    let to = Destination::Sftp(SftpTarget {
        host: "nas".into(),
        port: 22,
        user: "user".into(),
        key: Some("id".into()),
        directory: ".".into(),
        program: fake_sftp(dir.path(), body),
    });
    (dir, db, to)
}

/// A test starting a program at this moment can hold the new script open for a
/// few milliseconds, and Linux then refuses to run it. Try again if so.
fn send(db: &Path, to: &Destination) -> Result<Receipt, Error> {
    for _ in 0..50 {
        match export(db, "a.db", to) {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            done => return done,
        }
    }
    panic!("the script stayed busy")
}

#[test]
fn a_failing_server_reports_its_message() {
    let (_d, db, to) = setup("echo 'Permission denied' >&2; exit 255");
    let err = send(&db, &to).unwrap_err();
    assert!(err.to_string().contains("Permission denied"), "{err}");
}

#[test]
fn real_server_receives_verified_files_and_is_not_overwritten() {
    if !Path::new(SERVER).exists() {
        eprintln!("skipped: {SERVER} is not installed");
        return;
    }
    let real = "cat >\"$0.batch\"; cd \"$(dirname \"$0\")/remote\" && \
                exec /usr/bin/sftp -D /usr/lib/openssh/sftp-server -b \"$0.batch\"";
    let (dir, db, to) = setup(real);
    let receipt = send(&db, &to).unwrap();
    let remote = dir.path().join("remote");
    assert_eq!(
        fs::read_to_string(remote.join("a.db.sha256")).unwrap(),
        format!("{}  a.db\n", receipt.sha256)
    );
    assert_eq!(fs::read_dir(&remote).unwrap().count(), 2);
    assert!(matches!(send(&db, &to), Err(Error::Exists(_))));
}

/// A shell stand-in that understands just the batch commands we send. It lets
/// the failure paths run on machines without OpenSSH.
const EMULATOR: &str = r#"
remote="$(dirname "$0")/remote"
while read -r cmd a b; do
  a=${a#\"}; a=${a%\"}; b=${b#\"}; b=${b%\"}
  case "$cmd" in
    ls) echo "sftp> ls -1"; ls -1 "$remote" ;;
    put) cp "$a" "$remote/$b" ;;
    get) cp "$remote/$a" "$b"; if [ -e "$0.corrupt" ]; then echo junk >>"$b"; fi ;;
    rename) mv "$remote/$a" "$remote/$b" ;;
    rm) rm "$remote/$a" ;;
    mkdir) mkdir "$remote/$a" || exit 1 ;;
    rmdir) rmdir "$remote/$a" ;;
  esac
done
exit 0"#;

fn remote_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir.join("remote"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn emulated_upload_publishes_both_files() {
    let (dir, db, to) = setup(EMULATOR);
    send(&db, &to).unwrap();
    assert_eq!(remote_names(dir.path()), ["a.db", "a.db.sha256"]);
}

#[test]
fn a_running_export_keeps_others_out() {
    let (dir, db, to) = setup(EMULATOR);
    fs::create_dir(dir.path().join("remote/a.db.lock")).unwrap();
    assert!(matches!(send(&db, &to), Err(Error::Reserved { .. })));
    assert_eq!(remote_names(dir.path()), ["a.db.lock"]);
}

#[test]
fn a_corrupted_round_trip_is_removed_and_never_published() {
    let (dir, db, to) = setup(EMULATOR);
    fs::write(dir.path().join("sftp.corrupt"), b"").unwrap();
    assert!(matches!(send(&db, &to), Err(Error::Mismatch(_))));
    assert!(remote_names(dir.path()).is_empty());
}

#[test]
fn an_existing_checksum_alone_also_blocks_the_export() {
    let (dir, db, to) = setup(EMULATOR);
    let old = dir.path().join("remote/a.db.sha256");
    fs::write(&old, b"old").unwrap();
    assert!(matches!(send(&db, &to), Err(Error::Exists(_))));
    assert_eq!(fs::read(old).unwrap(), b"old");
}
