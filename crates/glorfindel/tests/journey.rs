//! One bad file, followed from discovery to quarantine and back, using the real
//! program and fake online services.
//!
//! NOTE(2026-12-31, Claude): written because every part had its own tests, but
//! nothing showed that they catch a bad file together. Run it with:
//!
//! ```text
//! cargo test -p glorfindel --features fake-services --test journey
//! ```

mod support;

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use support::{Fake, QUOTA, Seen, hashes, leak};
use tempfile::TempDir;

/// Harmless: it prints a word. The fake services are told to call it malware.
const SAMPLE: &str = "Write-Output 'harmless glorfindel test sample'\r\n";

struct Computer {
    work: TempDir,
    fake: Fake,
}

impl Computer {
    fn new() -> Computer {
        let work = TempDir::new().unwrap();
        fs::create_dir_all(work.path().join("files")).unwrap();
        fs::create_dir_all(work.path().join("data")).unwrap();
        // Look only at the test's own files, not at the rest of the computer.
        let settings = "discover = false\nhot_folders = []\nexclude = []\n";
        fs::write(work.path().join("data/glorfindel.toml"), settings).unwrap();
        // The real allowance of 4 a minute would slow the test down.
        let on = "enabled = true\nlimit = { per_minute = 100, per_day = 100 }\n";
        let lookup = format!("[virustotal]\n{on}[malwarebazaar]\n{on}[circl]\n{on}");
        fs::write(work.path().join("data/lookup.toml"), lookup).unwrap();
        let fake = Fake::start();
        Computer { work, fake }
    }

    fn data(&self) -> PathBuf {
        self.work.path().join("data")
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.work.path().join("files").join(name);
        fs::write(&path, contents).unwrap();
        path
    }

    /// Run the real program. Returns its exit code and what it printed.
    fn run(&self, args: &[&str]) -> (i32, String) {
        let done = Command::new(env!("CARGO_BIN_EXE_glorfindel"))
            .env("GLORFINDEL_FAKE_SERVICES", &self.fake.url)
            .arg("--data-dir")
            .arg(self.data())
            .args(args)
            .output()
            .unwrap();
        let text = [done.stdout, done.stderr].concat();
        let text = String::from_utf8_lossy(&text).into_owned();
        (done.status.code().unwrap(), text)
    }

    fn scan(&self) {
        let files = self.work.path().join("files");
        let (code, text) = self.run(&["scan", files.to_str().unwrap()]);
        assert_eq!(code, 0, "{text}");
    }

    fn sha256(&self, path: &Path) -> String {
        let (code, text) = self.run(&["lookup", path.to_str().unwrap()]);
        assert_eq!(code, 0, "{text}");
        let line = text.lines().find_map(|l| l.trim().strip_prefix("sha256"));
        line.expect(&text).trim().to_owned()
    }
}

/// The requests that spend allowance, so without the question about quota.
fn lookups(seen: &[Seen]) -> Vec<&Seen> {
    seen.iter().filter(|r| r.line != QUOTA).collect()
}

#[test]
fn a_bad_file_is_found_quarantined_and_restored() {
    let computer = Computer::new();
    let bad = computer.write("update.ps1", SAMPLE.as_bytes());
    let fine = computer.write("backup.ps1", b"Write-Output 'fine'\r\n");
    computer.scan();
    let sha256 = computer.sha256(&bad);
    computer.fake.add_malware(&sha256);

    let (code, text) = computer.run(&["check"]);
    assert_eq!(code, 3, "a detection has its own exit code: {text}");
    let verdict = text.lines().find(|l| l.starts_with(&sha256)).expect(&text);
    assert!(verdict.contains("Malicious"), "{verdict}");
    let (_, shown) = computer.run(&["lookup", fine.to_str().unwrap()]);
    assert!(!shown.contains("Malicious"), "{shown}");
    // Nobody knows this file. The program must not call that clean.
    assert!(shown.contains("NotFound"), "{shown}");

    // Listed and ticked, but moved only after an explicit yes.
    let (code, text) = computer.run(&["remediate"]);
    assert_eq!((code, text.contains("[x] flagged")), (1, true), "{text}");
    assert!(!text.contains("backup.ps1"), "{text}");
    let (code, text) = computer.run(&["remediate", "quarantine", "1"]);
    assert_eq!((code, bad.exists()), (1, true), "{text}");
    let (code, text) = computer.run(&["remediate", "quarantine", "1", "--yes"]);
    assert_eq!((code, bad.exists()), (0, false), "{text}");
    assert!(fine.exists(), "the wrong file was moved");
    let (code, text) = computer.run(&["remediate", "restore", "1", "--yes"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(fs::read(&bad).unwrap(), SAMPLE.as_bytes());

    let (code, text) = computer.run(&["verify"]);
    assert_eq!((code, text.contains("intact")), (0, true), "{text}");
}

#[test]
fn only_hashes_of_programs_leave_and_only_once() {
    let computer = Computer::new();
    let script = computer.write("update.ps1", SAMPLE.as_bytes());
    let secret = format!("$key = '{}{}'\r\n", "AKIA", "Q3EGRIZ7XV5PLM2K");
    let private = computer.write("deploy.ps1", secret.as_bytes());
    let letter = computer.write("letter.txt", b"Dear diary\n");
    computer.scan();
    let (code, text) = computer.run(&["check"]);
    assert_eq!(code, 0, "{text}");

    let seen = computer.fake.seen();
    for request in &seen {
        assert_eq!(leak(request), None);
    }
    let asked = lookups(&seen);
    assert_eq!(asked.len(), 3, "one lookup for each service: {seen:?}");
    for request in asked {
        assert_eq!(hashes(request), [computer.sha256(&script)]);
        for never_sent in [&private, &letter] {
            assert_ne!(hashes(request), [computer.sha256(never_sent)]);
        }
    }
    let (_, text) = computer.run(&["check"]);
    assert!(text.contains("0 looked up."), "{text}");
    assert_eq!(
        lookups(&computer.fake.seen()).len(),
        3,
        "allowance spent twice"
    );
}

#[test]
fn a_service_that_is_down_never_makes_a_file_look_checked() {
    let computer = Computer::new();
    let script = computer.write("update.ps1", SAMPLE.as_bytes());
    computer.scan();
    computer.fake.set_broken(true);
    let (code, text) = computer.run(&["check"]);
    assert_eq!((code, text.contains("incomplete")), (1, true), "{text}");
    let (_, shown) = computer.run(&["lookup", script.to_str().unwrap()]);
    assert!(shown.contains("verdict  unknown"), "{shown}");

    // Once it is back, the file is asked about again and caught.
    computer.fake.set_broken(false);
    computer.fake.add_malware(&computer.sha256(&script));
    let (_, text) = computer.run(&["check"]);
    assert!(text.contains("Malicious"), "{text}");
}

/// EICAR is the harmless file that every antivirus agrees to detect. It is put
/// together here and never stored, because an antivirus would delete it from
/// every copy of the repository. Ignored by default for the same reason: it
/// sets off alarms on the computer that runs it.
#[test]
#[ignore = "sets off antivirus alarms; run with --include-ignored"]
fn the_standard_antivirus_test_file_is_recognised() {
    let eicar = [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-",
        "TEST-FILE!$H+H*",
    ]
    .concat();
    let computer = Computer::new();
    let path = computer.write("eicar.com", eicar.as_bytes());
    computer.scan();
    let sha256 = computer.sha256(&path);
    // Published by EICAR, so this also checks our hashing against the world.
    let published = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    assert_eq!(sha256, published);
    computer.fake.add_malware(published);
    let (_, text) = computer.run(&["check"]);
    assert!(text.contains("Malicious"), "{text}");
}

/// Renaming the program picks the mode, and still moves nothing by itself.
#[test]
fn a_copy_named_aragorn_starts_in_remediate_mode() {
    let computer = Computer::new();
    let name = format!("aragorn{}", std::env::consts::EXE_SUFFIX);
    let renamed = computer.work.path().join(name);
    fs::copy(env!("CARGO_BIN_EXE_glorfindel"), &renamed).unwrap();
    // Another test may hold the new file open for a moment while it starts a
    // process of its own, and Linux won't run a file that is open for writing.
    let done = loop {
        let mut command = Command::new(&renamed);
        match command.arg("--data-dir").arg(computer.data()).output() {
            Err(e) if e.kind() == ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(20));
            }
            done => break done.unwrap(),
        }
    };
    let text = String::from_utf8_lossy(&done.stdout);
    assert!(text.contains("Nothing is flagged"), "{done:?}");
}

#[test]
fn the_leak_check_notices_leaks() {
    let clean = Seen {
        line: format!("GET /circl/lookup/sha256/{}", "a".repeat(64)),
        headers: vec![("host".into(), "127.0.0.1:1".into())],
        body: String::new(),
    };
    assert_eq!(leak(&clean), None);
    let with = |change: fn(&mut Seen)| {
        let mut request = clean.clone();
        change(&mut request);
        leak(&request)
    };
    assert!(with(|r| r.line.push_str("?name=update.ps1")).is_some());
    assert!(with(|r| r.body = "contents".into()).is_some());
    assert!(with(|r| r.headers.push(("x-host".into(), "my-pc".into()))).is_some());
    assert!(with(|r| r.line = "GET /circl/".into()).is_some());
    let quota = |r: &mut Seen| r.line = QUOTA.into();
    assert_eq!(with(quota), None);
}
