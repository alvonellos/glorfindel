use super::*;
use crate::ledger::SkipReason;
use std::fs;
use tempfile::TempDir;

/// A data folder and a folder to scan.
struct Setup {
    data: TempDir,
    files: TempDir,
    config: Config,
}

fn setup() -> Setup {
    let config = Config {
        hot_folders: vec![],
        exclude: vec![],
        discover: false,
        workers: 2,
        ..Config::default()
    };
    Setup {
        data: tempfile::tempdir().unwrap(),
        files: tempfile::tempdir().unwrap(),
        config,
    }
}

impl Setup {
    fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = tidy(self.files.path()).unwrap().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        path
    }

    fn store(&self) -> Store {
        Store::open(self.data.path()).unwrap()
    }

    fn options(&self) -> Options {
        Options {
            roots: vec![self.files.path().into()],
            ..Options::default()
        }
    }

    fn scan_with(&self, options: &Options) -> Progress {
        let stop = AtomicBool::new(false);
        run(&mut self.store(), &self.config, options, &stop, &mut |_| {}).unwrap()
    }

    fn scan(&self) -> Progress {
        self.scan_with(&self.options())
    }
}

#[test]
fn a_second_scan_reads_only_what_changed() {
    let s = setup();
    s.write("a.txt", "one");
    s.write("deep/er/b.txt", "two");
    let c = s.write("c.txt", "three");
    let first = s.scan();
    assert_eq!((first.hashed, first.folders, first.bytes), (3, 3, 11));
    assert!(first.finished && !first.resumed);
    assert_eq!(first.files(), 3);

    s.write("a.txt", "changed");
    fs::remove_file(&c).unwrap();
    let second = s.scan();
    assert_eq!((second.hashed, second.unchanged, second.gone), (1, 1, 1));
    assert_ne!(second.merkle_root, first.merkle_root);
    assert!(s.store().index.file(&encode(&c)).unwrap().is_none());

    s.write("a.txt", "one");
    s.write("c.txt", "three");
    assert_eq!(
        s.scan().merkle_root,
        first.merkle_root,
        "same files, same root"
    );
}

#[test]
fn nothing_new_adds_only_two_records() {
    let s = setup();
    s.write("a.txt", "one");
    s.scan();
    let before = s.store().head().count;
    s.scan();
    assert_eq!(s.store().head().count, before + 2, "started and finished");
}

#[test]
fn a_change_with_the_date_set_back_is_noticed() {
    let s = setup();
    let path = s.write("a.txt", "good");
    let date = path.metadata().unwrap().modified().unwrap();
    s.scan();
    s.write("a.txt", "evil");
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(date)
        .unwrap();
    assert_eq!(s.scan().hashed, 1);
}

#[test]
fn full_scans_and_old_records_are_read_again() {
    let mut s = setup();
    s.write("a.txt", "one");
    s.scan();
    let full = Options {
        full: true,
        ..s.options()
    };
    assert_eq!(s.scan_with(&full).hashed, 1);
    assert_eq!(s.scan().hashed, 0);
    s.config.rehash_after_days = 0;
    assert_eq!(s.scan().hashed, 1);
}

#[test]
fn a_stopped_scan_continues_where_it_was() {
    let s = setup();
    for i in 0..60 {
        s.write(&format!("d{}/f{i}", i % 7), format!("{i}"));
    }
    let some = Options {
        limit: Some(20),
        ..s.options()
    };
    let first = s.scan_with(&some);
    assert!(!first.finished && first.merkle_root.is_none());
    assert!((20..60).contains(&first.hashed), "{}", first.hashed);
    let second = s.scan();
    assert!(second.resumed && second.finished);
    assert_eq!(
        first.hashed + second.hashed,
        60,
        "nothing twice, nothing missed"
    );
    assert_eq!(second.unchanged, 0);

    // The interruption leaves no trace in the result.
    let fresh = Setup {
        data: tempfile::tempdir().unwrap(),
        ..s
    };
    assert_eq!(fresh.scan().merkle_root, second.merkle_root);
}

#[test]
fn restarting_or_scanning_elsewhere_begins_a_new_scan() {
    let s = setup();
    (0..20).for_each(|i| drop(s.write(&format!("sub/{i}"), "x")));
    let some = Options {
        limit: Some(2),
        ..s.options()
    };
    s.scan_with(&some);
    let restart = Options {
        restart: true,
        ..some
    };
    assert!(!s.scan_with(&restart).resumed);
    let elsewhere = Options {
        roots: vec![s.files.path().join("sub")],
        ..s.options()
    };
    let other = s.scan_with(&elsewhere);
    assert!(!other.resumed && other.finished);
}

#[test]
fn a_stop_request_is_obeyed() {
    let s = setup();
    s.write("a", "x");
    let stop = AtomicBool::new(true);
    let mut calls = 0;
    let result = run(&mut s.store(), &s.config, &s.options(), &stop, &mut |_| {
        calls += 1
    })
    .unwrap();
    assert!(!result.finished);
    assert_eq!((result.files(), calls), (0, 1));
}

#[test]
fn excluded_folders_and_our_own_data_are_left_alone() {
    let mut s = setup();
    s.write("keep/a", "x");
    s.write("skip/b", "x");
    s.config.exclude = vec![s.files.path().join("skip"), "/no/such/folder".into()];
    let mut store = Store::open(&s.files.path().join("our-data")).unwrap();
    let stop = AtomicBool::new(false);
    let result = run(&mut store, &s.config, &s.options(), &stop, &mut |_| {}).unwrap();
    assert_eq!(result.hashed, 1);
    let inside = Options {
        roots: vec![s.files.path().join("skip")],
        ..Options::default()
    };
    assert_eq!(
        s.scan_with(&inside).files(),
        0,
        "excluded even when asked for directly"
    );
}

#[test]
fn important_folders_and_programs_come_first() {
    let mut s = setup();
    s.config.workers = 1;
    s.config.hot_folders = vec![s.files.path().join("z/hot")];
    for name in ["a/doc.txt", "a/tool.exe", "z/hot/doc.txt", "z/hot/tool.exe"] {
        s.write(name, name);
    }
    s.scan();
    let mut order = Vec::new();
    let folder = s.data.path().join("ledger");
    let check = crate::ledger::Check::Everything;
    crate::ledger::Ledger::open(&folder, u64::MAX, check, |_, entry| {
        if let Event::File { path, tier, .. } = entry.event {
            let name = decode(&path);
            let name = name.strip_prefix(tidy(s.files.path()).unwrap()).unwrap();
            order.push((name.to_str().unwrap().replace('\\', "/"), tier));
        }
        Ok(())
    })
    .unwrap();
    let expected = [
        ("z/hot/tool.exe", Tier::HotProgram),
        ("a/tool.exe", Tier::Program),
        ("z/hot/doc.txt", Tier::HotFile),
        ("a/doc.txt", Tier::File),
    ];
    assert_eq!(order, expected.map(|(name, tier)| (name.to_owned(), tier)));
}

#[test]
fn running_programs_are_recorded_as_running() {
    let mut s = setup();
    s.config.discover = true;
    let me = tidy(&std::env::current_exe().unwrap()).unwrap();
    // Only this file, so that the test doesn't hash the whole build folder.
    let options = Options {
        roots: vec![me.clone()],
        ..Options::default()
    };
    assert_eq!(s.scan_with(&options).hashed, 1);
    let record = s.store().index.file(&encode(&me)).unwrap().unwrap();
    assert_eq!(record.tier, Some(Tier::Running));
}

#[test]
fn a_missing_root_is_an_error() {
    let s = setup();
    let options = Options {
        roots: vec!["/no/such/folder".into()],
        ..Options::default()
    };
    let stop = AtomicBool::new(false);
    let result = run(&mut s.store(), &s.config, &options, &stop, &mut |_| {});
    assert!(matches!(result, Err(Error::Io { .. })));
    assert!(!whole_computer().unwrap().is_empty());
}

#[test]
fn a_file_that_disappears_from_the_queue_is_not_an_error() {
    let s = setup();
    let path = s.write("a", "x");
    s.scan();
    s.write("b", "x");
    // Open the folder only, then delete both files before they are read.
    let folder_only = Options {
        limit: Some(0),
        ..s.options()
    };
    let stop = AtomicBool::new(false);
    let mut store = s.store();
    run(&mut store, &s.config, &folder_only, &stop, &mut |_| {}).unwrap();
    let item = |path: &Path| Item {
        path: encode(path),
        folder: false,
        tier: Tier::File,
        score: 0,
        hot: false,
    };
    let both = [item(&path), item(&path.with_file_name("b"))];
    store.queue.update(&both, &[]).unwrap();
    drop(store);
    fs::remove_file(&path).unwrap();
    fs::remove_file(path.with_file_name("b")).unwrap();
    let result = s.scan();
    assert_eq!((result.gone, result.hashed, result.unreadable), (1, 0, 0));
}

#[cfg(unix)]
#[test]
fn links_are_not_followed_and_circles_end() {
    use std::os::unix::fs::symlink;
    let s = setup();
    let file = s.write("a/file", "x");
    symlink(s.files.path(), s.files.path().join("a/circle")).unwrap();
    symlink(&file, s.files.path().join("link")).unwrap();
    symlink("/no/such/target", s.files.path().join("broken")).unwrap();
    let result = s.scan();
    assert_eq!((result.hashed, result.folders), (1, 2));
}

#[cfg(target_os = "linux")]
#[test]
fn names_that_are_not_unicode_are_scanned() {
    use std::os::unix::ffi::OsStrExt;
    let s = setup();
    let name = std::ffi::OsStr::from_bytes(b"odd\xff");
    let path = tidy(s.files.path()).unwrap().join(name);
    fs::write(&path, "x").unwrap();
    assert_eq!(s.scan().hashed, 1);
    assert!(s.store().index.file(&encode(&path)).unwrap().is_some());
    assert_eq!(s.scan().unchanged, 1);
}

fn hash_directly(path: &Path, prior: Option<Prior>) -> Outcome {
    let rules = Rules {
        hot: vec![],
        exclude: vec![],
        full: false,
        rehash_after: 1,
    };
    let item = Item {
        path: encode(path),
        folder: false,
        tier: Tier::File,
        score: 0,
        hot: false,
    };
    worker::work_safely(Job { item, prior }, &rules)
}

#[test]
fn an_unreadable_file_is_reported_once_and_never_as_clean() {
    // A folder where a file was expected stands in for a file that the system
    // refuses to open, since the tests may run with full rights.
    let dir = tempfile::tempdir().unwrap();
    let Outcome::Unreadable(Some(event)) = hash_directly(dir.path(), None) else {
        panic!("expected a skipped file")
    };
    let Event::Skipped { reason, .. } = *event else {
        panic!("expected a skipped file")
    };
    assert!(matches!(reason, SkipReason::Unreadable(_)));
    let prior = Prior {
        problem: Some(reason),
        ..Prior::default()
    };
    assert!(matches!(
        hash_directly(dir.path(), Some(prior)),
        Outcome::Unreadable(None)
    ));
}

#[test]
fn closed_folders_are_counted_and_their_files_kept() {
    let dir = tempfile::tempdir().unwrap();
    let rules = Rules {
        hot: vec![],
        exclude: vec![],
        full: false,
        rehash_after: 1,
    };
    let item = Item {
        path: encode(&dir.path().join("missing")),
        folder: true,
        tier: Tier::Folder,
        score: 0,
        hot: false,
    };
    let outcome = worker::work_safely(Job { item, prior: None }, &rules);
    assert!(matches!(outcome, Outcome::ClosedFolder));
    let (mut unsaved, mut progress) = (Unsaved::default(), Progress::default());
    unsaved.add("x".into(), outcome, &mut progress);
    unsaved.add("y".into(), Outcome::Unreadable(None), &mut progress);
    unsaved.add(
        "z".into(),
        Outcome::Vanished { known: false },
        &mut progress,
    );
    assert_eq!(
        (progress.closed_folders, progress.unreadable, progress.gone),
        (1, 1, 0)
    );
    assert!(unsaved.events.is_empty());
    assert_eq!(unsaved.finished.len(), 3);
}

#[test]
fn gone_means_the_disk_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("f");
    fs::write(&file, "x").unwrap();
    assert!(!worker::is_gone(&file));
    assert!(worker::is_gone(&dir.path().join("nothing")));
    assert!(worker::is_gone(&file.join("below a file")));
    assert!(worker::is_gone(dir.path()), "now a folder");
}

#[test]
fn a_fault_in_the_scanner_neither_hangs_nor_hides() {
    let s = setup();
    let bad = s.write("upsets-the-scanner", "x");
    s.write("folder/upsets-the-scanner/inside.txt", "x");
    s.write("fine.txt", "x");
    let first = s.scan();
    assert!(first.finished);
    assert_eq!(
        (first.hashed, first.unreadable, first.closed_folders),
        (1, 1, 1)
    );
    let record = s.store().index.file(&encode(&bad)).unwrap().unwrap();
    assert!(matches!(record.problem, Some(SkipReason::Unreadable(_))));
    // Reported once, not in every scan.
    let before = s.store().head().count;
    s.scan();
    assert_eq!(
        s.store().head().count,
        before + 2,
        "only the start and the end"
    );
}

// The two tests below: 2026-12-31, Claude, from the code review of pull request 1.

#[test]
fn an_unchanged_program_that_starts_running_moves_up() {
    let mut s = setup();
    let me = tidy(&std::env::current_exe().unwrap()).unwrap();
    let options = Options {
        roots: vec![me.clone()],
        ..Options::default()
    };
    assert_eq!(s.scan_with(&options).hashed, 1);
    let stored = |s: &Setup| s.store().index.file(&encode(&me)).unwrap().unwrap();
    let before = stored(&s);
    assert_ne!(before.tier, Some(Tier::Running));

    // Looking at running programs is what makes the difference here.
    s.config.discover = true;
    let again = s.scan_with(&options);
    assert_eq!((again.hashed, again.unchanged), (0, 1));
    let after = stored(&s);
    assert_eq!(after.tier, Some(Tier::Running));
    assert_eq!(after.recorded, before.recorded, "it was not read again");

    // The ledger holds it, so a rebuilt index says the same.
    let events = s.store().head().count;
    s.scan_with(&options);
    assert_eq!(s.store().head().count, events + 2, "recorded only once");
}

#[test]
fn a_new_exclusion_applies_to_a_scan_that_was_stopped() {
    let mut s = setup();
    for i in 0..40 {
        s.write(&format!("private/f{i}"), format!("{i}"));
    }
    let some = Options {
        limit: Some(5),
        ..s.options()
    };
    assert!(!s.scan_with(&some).finished);
    s.config.exclude = vec![s.files.path().join("private")];
    let next = s.scan();
    assert!(next.finished && !next.resumed);
    assert_eq!(next.hashed, 0, "queued files are off limits now");
}
