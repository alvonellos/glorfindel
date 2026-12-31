use super::*;
use std::fs;

fn note(text: &str) -> Event {
    Event::Note { text: text.into() }
}

/// Open the ledger that the epoch file at `path` belongs to.
fn open(path: &Path) -> Result<(Ledger, Vec<String>)> {
    let folder = path.parent().unwrap();
    let mut seen = Vec::new();
    let ledger = Ledger::open(
        folder,
        DEFAULT_EPOCH_BYTES,
        Check::Everything,
        |head, entry| {
            assert_eq!(head.count, seen.len() as u64 + 1);
            if let Event::Note { text } = entry.event {
                seen.push(text);
            }
            Ok(())
        },
    )?;
    Ok((ledger, seen))
}

/// A ledger holding "one", "two" and "three", closed again.
fn sample() -> (tempfile::TempDir, PathBuf, Head) {
    let dir = tempfile::tempdir().unwrap();
    let path = epoch_path(dir.path(), 0);
    let (mut ledger, _) = open(&path).unwrap();
    ledger.append(vec![note("one"), note("two")]).unwrap();
    ledger.append(vec![note("three")]).unwrap();
    let head = ledger.head();
    (dir, path, head)
}

fn torn_files(path: &Path) -> Vec<PathBuf> {
    fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "torn"))
        .collect()
}

#[test]
fn records_survive_reopening_and_the_chain_continues() {
    let (_dir, path, head) = sample();
    let (mut ledger, seen) = open(&path).unwrap();
    assert_eq!(seen, ["one", "two", "three"]);
    assert_eq!(ledger.head(), head);
    assert_eq!(ledger.end, fs::metadata(&path).unwrap().len());
    assert_eq!(ledger.epochs(), 1);
    assert!(ledger.recovered().is_none());
    ledger.append(vec![note("four")]).unwrap();
    assert_ne!(ledger.head().hex(), head.hex());
    drop(ledger);
    assert_eq!(open(&path).unwrap().1.len(), 4);
}

#[test]
fn changing_any_single_byte_is_noticed() {
    let (_dir, path, head) = sample();
    let good = fs::read(&path).unwrap();
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 1;
        fs::write(&path, &bad).unwrap();
        match open(&path) {
            Err(Error::LedgerCorrupt { .. }) => {}
            // Raising the last record's length looks like a crash. Its bytes are
            // set aside, and the shorter history is caught by the index.
            Ok((ledger, _)) => {
                assert!(ledger.recovered().is_some(), "byte {i} was accepted");
                assert!(ledger.head().count < head.count);
            }
            Err(other) => panic!("byte {i}: {other}"),
        }
    }
}

#[test]
fn a_crash_at_any_byte_loses_only_the_unfinished_record() {
    let (_dir, path, _) = sample();
    let good = fs::read(&path).unwrap();
    let mut ends = vec![HEADER];
    while *ends.last().unwrap() < good.len() {
        let at = *ends.last().unwrap();
        let len = u32::from_le_bytes(good[at..at + 4].try_into().unwrap()) as usize;
        ends.push(at + 4 + len + 32);
    }
    for cut in 0..good.len() {
        fs::write(&path, &good[..cut]).unwrap();
        let (mut ledger, seen) = open(&path).unwrap();
        let whole = ends.iter().filter(|end| **end <= cut).count().max(1) - 1;
        assert_eq!(seen.len(), whole, "cut at {cut}");
        let clean = cut < HEADER || ends.contains(&cut);
        assert_eq!(ledger.recovered().is_none(), clean, "cut at {cut}");
        if let Some(aside) = ledger.recovered() {
            assert_eq!(fs::read(aside).unwrap(), &good[ends[whole]..cut]);
        }
        ledger.append(vec![note("after the crash")]).unwrap();
        drop(ledger);
        assert_eq!(open(&path).unwrap().1.last().unwrap(), "after the crash");
    }
    assert!(!torn_files(&path).is_empty());
}

#[test]
fn records_cannot_be_reordered_or_removed() {
    let (_dir, path, _) = sample();
    let good = fs::read(&path).unwrap();
    let first = 4 + u32::from_le_bytes(good[HEADER..HEADER + 4].try_into().unwrap()) as usize + 32;
    let mut without_first = good[..HEADER].to_vec();
    without_first.extend(&good[HEADER + first..]);
    fs::write(&path, without_first).unwrap();
    assert!(matches!(
        open(&path),
        Err(Error::LedgerCorrupt { seq: 0, .. })
    ));
}

#[test]
fn zeros_after_a_power_cut_are_set_aside_but_hidden_data_is_not() {
    let (_dir, path, head) = sample();
    let good = fs::read(&path).unwrap();
    for zeros in [4, 100, 4100, 9000] {
        let mut padded = good.clone();
        padded.resize(good.len() + zeros, 0);
        fs::write(&path, &padded).unwrap();
        let (ledger, _) = open(&path).unwrap();
        assert_eq!(ledger.head(), head);
        assert!(ledger.recovered().is_some());
    }
    let mut hidden = good.clone();
    hidden.extend([0; 5000]);
    hidden.push(1);
    fs::write(&path, &hidden).unwrap();
    assert!(matches!(
        open(&path),
        Err(Error::LedgerCorrupt { seq: 3, .. })
    ));
}

#[test]
fn impossible_lengths_and_foreign_files_are_refused() {
    let (_dir, path, _) = sample();
    let mut huge = fs::read(&path).unwrap();
    huge.extend(u32::MAX.to_le_bytes());
    fs::write(&path, &huge).unwrap();
    assert!(matches!(
        open(&path),
        Err(Error::LedgerCorrupt { seq: 3, .. })
    ));
    for foreign in ["short", "this is somebody's diary, not a ledger"] {
        fs::write(&path, foreign).unwrap();
        assert!(matches!(open(&path), Err(Error::LedgerCorrupt { .. })));
        assert_eq!(fs::read_to_string(&path).unwrap(), foreign, "left alone");
    }
}

#[test]
fn a_valid_chain_with_an_unknown_event_is_an_error() {
    // As when an old version opens a newer ledger. Ignoring it would lose facts.
    let (_dir, path, head) = sample();
    let payload = br#"{"t":1,"event":"from_the_future"}"#;
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend((payload.len() as u32).to_le_bytes());
    bytes.extend(payload);
    bytes.extend(head.next(payload).hash);
    fs::write(&path, bytes).unwrap();
    assert!(matches!(open(&path), Err(Error::Json(_))));
}

#[test]
fn only_one_process_at_a_time() {
    let (_dir, path, _) = sample();
    let first = open(&path).unwrap();
    assert!(matches!(open(&path), Err(Error::Locked(_))));
    drop(first);
    open(&path).unwrap();
}

#[test]
fn oversized_records_are_refused_and_change_nothing() {
    let (_dir, path, head) = sample();
    let (mut ledger, _) = open(&path).unwrap();
    let batch = vec![note("fine"), note(&"x".repeat(MAX_RECORD))];
    assert!(ledger.append(batch).is_err());
    assert_eq!(ledger.head(), head);
    drop(ledger);
    assert_eq!(open(&path).unwrap().0.head(), head);
}

#[test]
fn an_error_from_the_visitor_stops_opening() {
    let (_dir, path, _) = sample();
    let folder = path.parent().unwrap();
    let stop = |_, _| Err(Error::Config("stop".into()));
    let result = Ledger::open(folder, DEFAULT_EPOCH_BYTES, Check::Everything, stop);
    assert!(matches!(result, Err(Error::Config(_))));
    // An epoch file is not a folder.
    let result = Ledger::open(&path, DEFAULT_EPOCH_BYTES, Check::Everything, |_, _| Ok(()));
    assert!(matches!(result, Err(Error::Io { .. })));
}

/// Open with tiny epochs, so that each call to `append` seals one.
fn open_small(folder: &Path, check: Check) -> Result<(Ledger, Vec<u64>)> {
    let mut seen = Vec::new();
    let ledger = Ledger::open(folder, HEADER as u64 + 1, check, |head, _| {
        seen.push(head.count);
        Ok(())
    })?;
    Ok((ledger, seen))
}

/// Three epochs holding two records each.
fn three_epochs() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, _) = open_small(dir.path(), Check::Everything).unwrap();
    for _ in 0..3 {
        ledger.append(vec![note("a"), note("b")]).unwrap();
    }
    assert_eq!(ledger.epochs(), 3);
    dir
}

#[test]
fn the_chain_runs_across_epochs() {
    let dir = three_epochs();
    let (mut ledger, seen) = open_small(dir.path(), Check::Everything).unwrap();
    assert_eq!(seen, [1, 2, 3, 4, 5, 6]);
    let sealed = fs::read(epoch_path(dir.path(), 1)).unwrap();
    ledger.append(vec![note("c")]).unwrap();
    assert_eq!(ledger.epochs(), 4);
    assert_eq!(
        fs::read(epoch_path(dir.path(), 1)).unwrap(),
        sealed,
        "sealed"
    );
}

#[test]
fn quick_opening_reads_only_the_epochs_it_needs() {
    let dir = three_epochs();
    for (after, expected) in [
        (0, vec![1, 2, 3, 4, 5, 6]),
        (1, vec![1, 2, 3, 4, 5, 6]),
        (2, vec![1, 2, 3, 4, 5, 6]),
        (3, vec![3, 4, 5, 6]),
        (6, vec![5, 6]),
        (99, vec![5, 6]),
    ] {
        let (ledger, seen) = open_small(dir.path(), Check::After(after)).unwrap();
        assert_eq!(seen, expected, "after {after}");
        assert_eq!(ledger.head().count, 6);
    }
}

#[test]
fn damage_in_a_sealed_epoch_is_found_by_a_full_check() {
    let dir = three_epochs();
    let path = epoch_path(dir.path(), 0);
    let good = fs::read(&path).unwrap();
    for bad in [&good[..good.len() - 1], &good[..HEADER], &good[..10], &[]] {
        fs::write(&path, bad).unwrap();
        let full = open_small(dir.path(), Check::Everything);
        assert!(
            matches!(full, Err(Error::LedgerCorrupt { .. })),
            "{}",
            bad.len()
        );
        open_small(dir.path(), Check::After(6)).unwrap();
    }
}

#[test]
fn missing_and_swapped_epochs_are_noticed() {
    let dir = three_epochs();
    let path = |epoch| epoch_path(dir.path(), epoch);
    fs::rename(path(1), dir.path().join("elsewhere")).unwrap();
    let missing = open_small(dir.path(), Check::After(6)).unwrap_err();
    assert!(missing.to_string().contains("00000001.gfl is missing"));
    fs::rename(path(2), path(1)).unwrap();
    assert!(open_small(dir.path(), Check::Everything).is_err());
}

#[test]
fn a_crash_while_starting_an_epoch_is_repaired() {
    let dir = three_epochs();
    let head = open_small(dir.path(), Check::Everything).unwrap().0.head();
    for cut in [0, 10, HEADER - 1] {
        fs::write(epoch_path(dir.path(), 3), &head.header(3)[..cut]).unwrap();
        for check in [Check::After(6), Check::Everything] {
            let (ledger, _) = open_small(dir.path(), check).unwrap();
            assert_eq!((ledger.head(), ledger.epochs()), (head, 4));
        }
    }
}

#[test]
fn stored_format_is_stable() {
    // Old ledgers must open in every later version, so this text may not change.
    let skipped = Entry {
        time: 5,
        event: Event::Skipped {
            path: "/a".into(),
            reason: SkipReason::Unreadable("denied".into()),
        },
    };
    let text = r#"{"t":5,"event":"skipped","path":"/a","reason":"unreadable","detail":"denied"}"#;
    assert_eq!(serde_json::to_string(&skipped).unwrap(), text);
    assert_eq!(serde_json::from_str::<Entry>(text).unwrap(), skipped);
    let file = r#"{"t":5,"event":"file","path":"/a","meta":{"size":1,"modified":2,"created":null,"accessed":null,"changed":null,"file_id":"1:2"},"fast":"f","sha256":"s","sha1":"1","md5":"m","ssdeep":null,"mime":"text/plain","tier":"running"}"#;
    let entry: Entry = serde_json::from_str(file).unwrap();
    assert_eq!(serde_json::to_string(&entry).unwrap(), file);
}

/// Three epochs holding two, one and one records, closed again.
fn sealed() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = epoch_path(dir.path(), 0);
    let (mut ledger, _) = open(&path).unwrap();
    assert_eq!(ledger.seal().unwrap(), None, "nothing to seal yet");
    ledger.append(vec![note("one"), note("two")]).unwrap();
    ledger.seal().unwrap().unwrap();
    ledger.append(vec![note("three")]).unwrap();
    ledger.seal().unwrap().unwrap();
    assert_eq!(ledger.seal().unwrap(), None, "the new epoch is empty");
    ledger.append(vec![note("four")]).unwrap();
    assert_eq!(ledger.epochs(), 3);
    assert_eq!(ledger.seals().len(), 2);
    (dir, path)
}

fn read_seal(path: &Path) -> Seal {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn a_seal_describes_its_epoch_and_links_to_the_one_before() {
    let (dir, path) = sealed();
    let (ledger, seen) = open(&path).unwrap();
    assert_eq!(seen, ["one", "two", "three", "four"]);
    let first = read_seal(&ledger.seals()[0]);
    let second = read_seal(&ledger.seals()[1]);
    assert_eq!((first.records, first.records_before), (2, 0));
    assert_eq!((second.records, second.records_before), (1, 2));
    assert_eq!(first.previous, Head::genesis().hex());
    assert_eq!(second.previous, first.head);

    // The root is over the records exactly as they are stored.
    let bytes = fs::read(epoch_path(dir.path(), 0)).unwrap();
    let mut reader = &bytes[HEADER..];
    let mut leaves = Vec::new();
    while let Ok(Frame::Record(payload, _)) = read_frame(&mut reader) {
        leaves.push(merkle::leaf(&payload));
    }
    assert_eq!(first.merkle_root, hex(&merkle::root_of(&leaves)));
    let proof = merkle::prove(&leaves, 1).unwrap();
    assert!(merkle::verify(leaves[1], &proof, merkle::root_of(&leaves)));
}

#[test]
fn a_lost_seal_is_made_again_byte_for_byte() {
    let (dir, path) = sealed();
    let seal = Seal::path(dir.path(), 0);
    let before = fs::read(&seal).unwrap();
    fs::remove_file(&seal).unwrap();
    // A quick start doesn't read old epochs, so it doesn't notice.
    let quick = Ledger::open(dir.path(), DEFAULT_EPOCH_BYTES, Check::After(4), |_, _| {
        Ok(())
    });
    assert_eq!(quick.unwrap().seals().len(), 1);
    assert_eq!(open(&path).unwrap().0.seals().len(), 2);
    assert_eq!(fs::read(&seal).unwrap(), before);
}

#[test]
fn a_changed_or_unreadable_seal_is_noticed() {
    let (dir, path) = sealed();
    let seal = Seal::path(dir.path(), 1);
    let mut changed = read_seal(&seal);
    changed.records += 1;
    fs::write(&seal, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(matches!(
        open(&path),
        Err(Error::LedgerCorrupt { seq: 2, .. })
    ));
    fs::remove_file(&seal).unwrap();
    fs::create_dir(&seal).unwrap();
    assert!(matches!(open(&path), Err(Error::Io { .. })));
}

#[test]
fn a_crash_between_sealing_and_the_next_epoch_does_no_harm() {
    let (dir, path) = sealed();
    // As if the power went out after the second seal was written.
    fs::remove_file(epoch_path(dir.path(), 2)).unwrap();
    let (mut ledger, _) = open(&path).unwrap();
    assert_eq!(ledger.seals().len(), 1, "epoch 1 is not finished yet");
    ledger.append(vec![note("more")]).unwrap();
    assert_eq!(ledger.seal().unwrap().unwrap().records, 2);
    drop(ledger);
    assert_eq!(open(&path).unwrap().0.seals().len(), 2);
}

#[test]
fn a_full_epoch_stays_below_githubs_file_limit() {
    let largest = DEFAULT_EPOCH_BYTES + 2 * MAX_RECORD as u64;
    assert!(DEFAULT_EPOCH_BYTES >= 1024 * 1024 && largest < 100_000_000);
}

#[test]
fn actions_on_files_are_kept_in_the_history() {
    let event = Event::Remediation {
        item: "1".into(),
        action: "quarantine".into(),
        path: "/bad".into(),
        sha256: "00".into(),
        source: "user".into(),
        reason: "malicious".into(),
        detail: "done".into(),
    };
    let text = serde_json::to_string(&event).unwrap();
    assert!(
        text.starts_with(r#"{"event":"remediation","item":"1""#),
        "{text}"
    );
    assert_eq!(serde_json::from_str::<Event>(&text).unwrap(), event);
}
