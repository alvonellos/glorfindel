use super::*;
use std::fs;
use tempfile::TempDir;

struct Setup {
    data: TempDir,
    files: TempDir,
}

fn setup() -> Setup {
    let s = Setup {
        data: tempfile::tempdir().unwrap(),
        files: tempfile::tempdir().unwrap(),
    };
    // Keep the tests away from the real computer's programs.
    s.settings("discover = false\nhot_folders = []\nexclude = []");
    s
}

impl Setup {
    fn data_folder(&self) -> &std::path::Path {
        self.data.path()
    }

    fn settings(&self, text: &str) {
        fs::write(self.data.path().join("glorfindel.toml"), text).unwrap();
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> String {
        let path = self.files.path().join(name);
        fs::write(&path, contents).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn try_run(&self, words: &[&str]) -> Result<(u8, String), Error> {
        let data = self.data.path().to_str().unwrap();
        let args = ["glorfindel", "--data-dir", data]
            .into_iter()
            .chain(words.iter().copied());
        let (mut out, mut log) = (Vec::new(), Vec::new());
        let code = run(Args::parse_from(args), &mut out, &mut log)?;
        Ok((code, String::from_utf8([log, out].concat()).unwrap()))
    }

    fn run(&self, words: &[&str]) -> (u8, String) {
        self.try_run(words).unwrap()
    }

    fn scan(&self) -> (u8, String) {
        self.run(&["scan", self.files.path().to_str().unwrap()])
    }
}

#[test]
fn scan_then_ask_about_the_files() {
    let s = setup();
    let path = s.write("Invoice.txt", "abc");
    assert!(s.run(&["status"]).1.contains("never finished"));
    let (code, text) = s.scan();
    assert_eq!(code, 0);
    assert!(text.contains("read         1 files, 3 bytes"), "{text}");
    let md5 = "900150983cd24fb0d6963f7d28e17f72";
    for question in [["lookup", md5], ["lookup", &path], ["search", "invoice"]] {
        let (code, text) = s.run(&question);
        assert_eq!(code, 0, "{question:?}");
        assert!(
            text.contains(md5) && text.contains("verdict  unknown"),
            "{text}"
        );
    }
    let (_, status) = s.run(&["status"]);
    assert!(status.contains("files        1 (0 unreadable)"), "{status}");
    assert!(status.contains("last scan    20"), "{status}");
    assert_eq!(
        s.run(&["search", "nowhere"]),
        (1, "Nothing found.\n".into())
    );
    assert_eq!(s.run(&["lookup", "/no/such/file"]).0, 1);
}

#[test]
fn an_unfinished_scan_says_so_and_continues() {
    let s = setup();
    (0..9).for_each(|i| drop(s.write(&i.to_string(), "x")));
    let folder = s.files.path().to_str().unwrap().to_owned();
    let (code, text) = s.run(&["scan", &folder, "--limit", "1"]);
    assert_eq!(code, 1);
    assert!(text.contains("Not finished"));
    assert!(s.run(&["status"]).1.contains("was interrupted"));
    let (code, text) = s.scan();
    assert_eq!(code, 0);
    assert!(text.contains("Continued") && text.contains("merkle root"));
}

#[test]
fn suspicious_details_are_pointed_out() {
    let s = setup();
    let mut program = vec![0u8; 256];
    program[..2].copy_from_slice(b"MZ");
    s.write("holiday.jpg", &program);
    let key = format!(
        "#!/bin/sh\nTOKEN={}{}\n",
        "ghp_", "abcdefghijABCDEFGHIJ0123456789abcdef"
    );
    s.write("deploy.sh", key);
    s.scan();
    assert!(
        s.run(&["search", "holiday"])
            .1
            .contains("harmless-looking name")
    );
    let (_, deploy) = s.run(&["search", "deploy"]);
    assert!(deploy.contains("seems to hold a password") && !deploy.contains("ghp_"));
    let (code, list) = s.run(&["candidates"]);
    assert_eq!(code, 0);
    let (ask, withheld) = list.split_once("Held back").unwrap();
    assert!(ask.contains("holiday.jpg") && withheld.contains("deploy.sh"));
}

#[test]
fn opinions_are_shown_with_their_source() {
    let s = setup();
    s.write("a.exe", "abc");
    s.scan();
    let mut store = Store::open(s.data.path()).unwrap();
    let opinion = glorfindel_core::verdict::Opinion {
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
        source: "virustotal".into(),
        state: glorfindel_core::verdict::State::Malicious,
        detail: "60 of 72 engines".into(),
        license: "test".into(),
        checked: i64::MAX, // Recorded as "now".
    };
    store
        .record(vec![glorfindel_core::ledger::Event::Verdict(opinion)])
        .unwrap();
    drop(store);
    let (_, text) = s.run(&["search", "a.exe"]);
    assert!(
        text.contains("virustotal: Malicious (60 of 72 engines)"),
        "{text}"
    );
    assert_eq!(s.run(&["candidates"]).0, 1, "already answered");
}

#[test]
fn unreadable_files_show_their_problem() {
    let s = setup();
    let mut store = Store::open(s.data.path()).unwrap();
    let reason = glorfindel_core::ledger::SkipReason::CloudOnly;
    let event = glorfindel_core::ledger::Event::Skipped {
        path: "/cloudy".into(),
        reason,
    };
    store.record(vec![event]).unwrap();
    drop(store);
    assert!(
        s.run(&["search", "cloudy"])
            .1
            .contains("problem  CloudOnly")
    );
    assert_eq!(s.run(&["candidates"]).0, 1);
}

#[test]
fn similar_files_by_path_or_hash() {
    let s = setup();
    let text: String = (0..3000u32).map(|i| format!("{} ", i * i)).collect();
    let original = s.write("original", &text);
    s.write("edited", text.replacen("1000000", "tampered", 1));
    s.scan();
    let (code, found) = s.run(&["similar", &original]);
    assert_eq!(code, 0);
    assert!(
        found.starts_with("100") && found.contains("edited"),
        "{found}"
    );
    assert_eq!(s.run(&["similar", "3:abcdefgh:x"]).0, 1);
    assert!(s.try_run(&["similar", "/no/such/file"]).is_err());
}

#[test]
fn verify_and_rebuild() {
    let s = setup();
    s.write("a", "x");
    s.scan();
    let (_, before) = s.run(&["verify"]);
    assert!(
        before.contains("intact") && before.contains("records  3"),
        "{before}"
    );
    assert!(s.run(&["rebuild"]).1.contains("from 3 records"));
    assert_eq!(s.run(&["verify"]).1, before);
    let ledger = s.data.path().join("ledger/00000000.gfl");
    let mut bytes = fs::read(&ledger).unwrap();
    // Leave half a record behind, as a crash would.
    let half = bytes.len() - 5;
    bytes.truncate(half);
    fs::write(&ledger, &bytes).unwrap();
    assert!(
        s.try_run(&["status"])
            .unwrap_err()
            .to_string()
            .contains("rebuild")
    );
    let (_, text) = s.run(&["rebuild"]);
    assert!(text.contains("from 2 records"), "{text}");
    bytes[100] ^= 1;
    fs::write(&ledger, &bytes).unwrap();
    assert!(matches!(
        s.try_run(&["verify"]),
        Err(Error::LedgerCorrupt { .. })
    ));
}

#[test]
fn a_crash_is_mentioned() {
    let s = setup();
    s.scan();
    let ledger = s.data.path().join("ledger/00000000.gfl");
    let mut bytes = fs::read(&ledger).unwrap();
    bytes.extend([9, 0, 0, 0, b'{']);
    fs::write(&ledger, bytes).unwrap();
    assert!(s.run(&["status"]).1.contains("cut short"));
    assert!(!s.run(&["status"]).1.contains("cut short"), "only once");
}

#[test]
fn settings_are_written_once_and_checked() {
    let s = setup();
    fs::remove_file(s.data.path().join("glorfindel.toml")).unwrap();
    assert!(s.run(&["config", "--write"]).1.contains("Wrote"));
    let (_, shown) = s.run(&["config", "--write"]);
    assert!(shown.starts_with("# ") && shown.contains("rehash_after_days = 30"));
    s.settings("nonsense = 1");
    assert!(s.try_run(&["config"]).is_err());
    let folder = s.files.path().to_str().unwrap();
    assert!(matches!(
        s.try_run(&["scan", folder]),
        Err(Error::Config(_))
    ));
}

/// An output that fails the way a closed pipe or a full disk does.
struct Broken(io::ErrorKind);

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(self.0.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_closed_pipe_is_fine_but_a_full_disk_is_not() {
    let s = setup();
    let data = s.data.path().to_str().unwrap();
    let status = || Args::parse_from(["glorfindel", "--data-dir", data, "status"]);
    let mut closed = Broken(io::ErrorKind::BrokenPipe);
    assert_eq!(run(status(), &mut closed, &mut io::sink()).unwrap(), 0);
    let mut full = Broken(io::ErrorKind::StorageFull);
    assert!(run(status(), &mut full, &mut io::sink()).is_err());
}

#[test]
fn dates_are_right_across_leap_years() {
    for (millis, expected) in [
        (0, "1970-01-01 00:00:00 UTC"),
        (951_782_400_000, "2000-02-29 00:00:00 UTC"),
        (1_798_761_599_999, "2026-12-31 23:59:59 UTC"),
        (4_107_542_400_000, "2100-03-01 00:00:00 UTC"),
        (-1, "1969-12-31 23:59:59 UTC"),
    ] {
        assert_eq!(date(millis), expected);
    }
}

#[test]
fn there_is_a_default_data_folder() {
    assert!(default_data_dir().unwrap().ends_with("glorfindel"));
}

#[test]
fn anchoring_seals_the_ledger_but_needs_a_finished_part() {
    let s = setup();
    let nowhere = ["--calendar", "http://127.0.0.1:1"];
    let (code, text) = s.run(&["anchor", nowhere[0], nowhere[1]]);
    assert_eq!((code, text.contains("Use --seal")), (1, true), "{text}");
    s.write("a", "abc");
    s.scan();
    let (code, text) = s.run(&["anchor", "--seal", nowhere[0], nowhere[1]]);
    assert_eq!((code, text.contains("waiting      1")), (1, true), "{text}");
    assert!(s.data.path().join("ledger/00000000.seal").is_file());
    assert!(s.run(&["verify"]).1.contains("epochs   2"));
}

const SOURCES_OFF: &str = "[virustotal]\nenabled = false\nlimit = { per_minute = 1, per_day = 1 }\n\
[circl]\nenabled = false\nlimit = { per_minute = 1, per_day = 1 }\n\
[malwarebazaar]\nenabled = false\nlimit = { per_minute = 1, per_day = 1 }\n";

/// Scan one script, then point `check` at an NSRL database holding `listed`.
/// Everything stays on this computer.
fn check_offline(listed: impl Fn(&str) -> String) -> (u8, String) {
    let setup = setup();
    let script = setup.write("tool.sh", "#!/bin/sh\necho hello\n");
    setup.scan();
    let (_, shown) = setup.run(&["lookup", &script]);
    let sha256 = shown
        .lines()
        .find_map(|line| line.trim().strip_prefix("sha256"))
        .unwrap()
        .trim()
        .to_owned();
    let data = TempDir::new().unwrap();
    let database = data.path().join("rds.db");
    let db = rusqlite::Connection::open(&database).unwrap();
    db.execute_batch("CREATE TABLE FILE (file_name TEXT, md5 TEXT, sha1 TEXT, sha256 TEXT)")
        .unwrap();
    db.execute(
        "INSERT INTO FILE VALUES ('tool', '', '', ?1)",
        [listed(&sha256)],
    )
    .unwrap();
    // The data folder is the one the other commands use.
    let folder = setup.data_folder();
    let text = format!("nsrl_database = '{}'\n{SOURCES_OFF}", database.display());
    fs::write(folder.join("lookup.toml"), text).unwrap();
    let first = setup.run(&["check"]);
    let (_, after) = setup.run(&["lookup", &script]);
    assert!(after.contains("verdict  nsrl:"), "{after}");
    assert_eq!(setup.run(&["check"]).1, "0 looked up.\n");
    first
}

#[test]
fn check_records_what_a_source_says() {
    let (code, out) = check_offline(str::to_uppercase);
    assert_eq!(code, 0);
    assert!(out.contains("Known") && out.contains("tool.sh"), "{out}");
    assert!(out.ends_with("1 looked up.\n"), "{out}");
}

#[test]
fn check_never_calls_an_unlisted_file_clean() {
    let (_, out) = check_offline(|_| "0".repeat(64));
    assert!(out.contains("Unknown"), "{out}");
}

#[test]
fn imported_hashes_flag_a_scanned_script() {
    let s = setup();
    let script = s.write("bad.sh", "#!/bin/sh\necho imported\n");
    s.scan();
    let (_, shown) = s.run(&["lookup", &script]);
    let sha256 = shown
        .lines()
        .find_map(|line| line.trim().strip_prefix("sha256"))
        .unwrap()
        .trim()
        .to_owned();
    let list = s.write("list.txt", format!("# export\n{sha256}\n"));
    let (_, added) = s.run(&["import-hashes", &list, "--name", "bazaar"]);
    assert_eq!(added, "1 hashes added, 0 lines rejected.\n");
    fs::write(s.data_folder().join("lookup.toml"), SOURCES_OFF).unwrap();
    assert_eq!(s.run(&["detections"]).0, 0);
    // A second copy must be listed too.
    s.write("copy.sh", "#!/bin/sh\necho imported\n");
    s.scan();
    let (code, out) = s.run(&["check"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("Malicious"), "{out}");
    assert!(out.contains("bad.sh") && out.contains("copy.sh"), "{out}");
    let (code, listed) = s.run(&["detections"]);
    assert_eq!(code, 3);
    assert!(
        listed.contains("hashlist") && listed.contains("copy.sh"),
        "{listed}"
    );
    let (_, after) = s.run(&["lookup", &script]);
    assert!(after.contains("hashlist: Malicious"), "{after}");
}

#[test]
fn a_list_imported_after_checking_still_catches_the_file() {
    let s = setup();
    let script = s.write("late.sh", "#!/bin/sh\necho late\n");
    s.scan();
    let (_, shown) = s.run(&["lookup", &script]);
    let sha256 = shown
        .lines()
        .find_map(|line| line.trim().strip_prefix("sha256"))
        .unwrap()
        .trim()
        .to_owned();
    fs::write(s.data_folder().join("lookup.toml"), SOURCES_OFF).unwrap();
    let first = s.write("one.txt", "0".repeat(64));
    s.run(&["import-hashes", &first, "--name", "one"]);
    assert_eq!(s.run(&["check"]).0, 0);
    let second = s.write("two.csv", format!("\"x\", \"{sha256}\"\n"));
    s.run(&["import-hashes", &second, "--name", "two"]);
    let (code, out) = s.run(&["check"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("late.sh"), "{out}");
    assert_eq!(s.run(&["check"]).1, "0 looked up.\n");
}

#[test]
fn an_unusable_list_fails_loudly() {
    let s = setup();
    let list = s.write("md5.txt", "d41d8cd98f00b204e9800998ecf8427e\n");
    let (code, out) = s.run(&["import-hashes", &list, "--name", "md5"]);
    assert_eq!(
        (code, out.as_str()),
        (1, "0 hashes added, 1 lines rejected.\n")
    );
}

#[test]
fn verify_mentions_a_record_cut_short_and_the_next_scan_repairs_it() {
    let s = setup();
    s.write("a", "abc");
    s.scan();
    let ledger = s.data_folder().join("ledger");
    let part = fs::read_dir(&ledger)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|e| e == "gfl"))
        .unwrap();
    // What a power cut leaves: a length, then a record that stops part way.
    let mut bytes = fs::read(&part).unwrap();
    bytes.extend(100u32.to_le_bytes());
    bytes.extend(b"{\"seq\":");
    fs::write(&part, bytes).unwrap();
    let (code, text) = s.run(&["verify"]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("The last run was cut short"), "{text}");
    s.scan();
    assert!(!s.run(&["verify"]).1.contains("cut short"));
}

#[test]
fn markers_are_written_only_when_asked_for() {
    let s = setup();
    s.write("a.txt", "abc");
    let folder = s.files.path().to_str().unwrap().to_owned();
    let place = s.files.path().join(".glorfindel");
    s.scan();
    assert!(!place.exists());
    let (code, text) = s.run(&["markers", "check", &folder]);
    assert!(code == 1 && text.contains("no marker"), "{text}");

    let (code, text) = s.run(&["scan", &folder, "--markers"]);
    assert_eq!(code, 0);
    assert!(text.contains("1 folders marked, 0 left out"), "{text}");
    let (code, text) = s.run(&["markers", "check", &folder]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("This folder says: scanned 20"), "{text}");
    assert!(text.contains("1 folders match the ledger, 0 do not."));

    s.write("a.txt", "changed");
    s.scan();
    let (code, text) = s.run(&["markers", "check", &folder]);
    assert!(code == 1 && text.contains("different"), "{text}");

    let (code, text) = s.run(&["markers", "remove", &folder]);
    assert_eq!((code, text.as_str()), (0, "1 markers removed, 0 failed\n"));
    assert!(!place.exists());
}

#[test]
fn an_unfinished_scan_writes_no_markers() {
    let s = setup();
    s.write("a.txt", "abc");
    s.write("b.txt", "abcd");
    let folder = s.files.path().to_str().unwrap().to_owned();
    let (code, _) = s.run(&["scan", &folder, "--markers", "--limit", "1"]);
    assert_eq!(code, 1);
    assert!(!s.files.path().join(".glorfindel").exists());
}

#[test]
fn a_folder_with_a_foreign_file_is_reported() {
    let s = setup();
    let folder = s.files.path().to_str().unwrap().to_owned();
    let (code, text) = s.run(&["markers", "check", &folder]);
    assert!(code == 1 && text.contains("nothing could be compared"));
    s.write(".glorfindel", "mine");
    let (_, text) = s.run(&["scan", &folder, "--markers"]);
    assert!(
        text.contains("0 folders marked, 0 left out, 1 failed"),
        "{text}"
    );
    let (code, text) = s.run(&["markers", "check", &folder]);
    assert!(code == 1 && text.contains("not ours"), "{text}");
    assert!(s.run(&["verify"]).1.contains("intact"));
}

#[test]
fn an_excluded_folder_gets_no_marker_even_if_it_was_scanned_before() {
    let s = setup();
    let secret = s.files.path().join("private");
    fs::create_dir(&secret).unwrap();
    fs::write(secret.join("a.txt"), "abc").unwrap();
    s.write("b.txt", "abcd");
    assert_eq!(s.scan().0, 0);
    s.settings(&format!(
        "discover = false\nhot_folders = []\nexclude = ['{}']",
        secret.display()
    ));
    let folder = s.files.path().to_str().unwrap().to_owned();
    let (_, text) = s.run(&["scan", &folder, "--markers"]);
    assert!(text.contains("1 folders marked, 1 left out"), "{text}");
    assert!(!secret.join(".glorfindel").exists());
}
