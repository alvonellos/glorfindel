use super::*;
use crate::hashing::hash_reader;

fn index() -> Index {
    Index::prepare(Connection::open_in_memory().unwrap()).unwrap()
}

fn file(path: &str, contents: &[u8]) -> Event {
    let read = hash_reader(contents).unwrap();
    Event::File {
        path: path.into(),
        meta: FileMeta {
            size: read.size,
            ..Default::default()
        },
        fast: hex(blake3::hash(contents).as_bytes()),
        digests: read.digests,
        mime: read.mime,
        tier: Tier::Program,
        secret: read.secret,
    }
}

fn gone(path: &str) -> Event {
    Event::Gone { path: path.into() }
}

/// Apply events as if they were the next ledger records.
fn apply(index: &mut Index, events: Vec<Event>) {
    let start = index.head().unwrap().map_or(0, |h| h.count);
    let entries: Vec<_> = events
        .into_iter()
        .enumerate()
        .map(|(i, event)| {
            let count = start + i as u64 + 1;
            let head = Head {
                count,
                hash: [count as u8; 32],
            };
            (
                head,
                Entry {
                    time: count as i64,
                    event,
                },
            )
        })
        .collect();
    index.apply(&entries).unwrap();
}

fn found(records: Vec<FileRecord>) -> Vec<String> {
    records.into_iter().map(|r| r.path).collect()
}

#[test]
fn any_hash_finds_all_the_others() {
    let mut index = index();
    apply(
        &mut index,
        vec![
            file("/a", b"abc"),
            file("/copy", b"abc"),
            file("/b", b"xyz"),
        ],
    );
    let content = index.file("/a").unwrap().unwrap().content.unwrap();
    let d = &content.digests;
    for hash in [
        &d.sha256,
        &d.sha1,
        &d.md5,
        &content.fast,
        &d.sha256.to_uppercase(),
    ] {
        let records = index.by_hash(hash).unwrap();
        assert!(records.iter().all(|r| r.content.as_ref() == Some(&content)));
        assert_eq!(found(records), ["/a", "/copy"], "{hash}");
    }
    for junk in ["", "abcd", "not hex at all"] {
        assert!(index.by_hash(junk).unwrap().is_empty());
    }
    let totals = Totals {
        files: 3,
        unreadable: 0,
        contents: 2,
    };
    assert_eq!(index.totals().unwrap(), totals);
}

#[test]
fn the_newest_event_for_a_path_wins() {
    let mut index = index();
    let locked = SkipReason::Unreadable("locked".into());
    apply(&mut index, vec![file("/a", b"one"), file("/a", b"two")]);
    let record = index.file("/a").unwrap().unwrap();
    assert_eq!(record.recorded, 2);
    assert_eq!(record.tier, Some(Tier::Program));
    assert_eq!(record.meta.unwrap().size, 3);
    let skipped = Event::Skipped {
        path: "/a".into(),
        reason: locked.clone(),
    };
    apply(&mut index, vec![skipped]);
    let record = index.file("/a").unwrap().unwrap();
    assert_eq!(
        record.content, None,
        "old hashes must not pass for current ones"
    );
    assert_eq!(record.problem, Some(locked));
    assert_eq!(index.totals().unwrap().unreadable, 1);
    apply(&mut index, vec![file("/a", b"three")]);
    assert_eq!(index.file("/a").unwrap().unwrap().problem, None);
    apply(&mut index, vec![gone("/a")]);
    assert_eq!(index.file("/a").unwrap(), None);
}

#[test]
fn search_matches_parts_of_paths_literally() {
    let mut index = index();
    let names = [
        "/Users/x/Setup.exe",
        "/tmp/100%_\"done\".txt",
        "/tmp/ab",
        "/é/ÀB",
    ];
    apply(
        &mut index,
        names.iter().map(|n| file(n, n.as_bytes())).collect(),
    );
    let search = |text: &str| found(index.search(text, 10).unwrap());
    assert_eq!(search("setup"), ["/Users/x/Setup.exe"]);
    assert_eq!(search("%_\"done"), ["/tmp/100%_\"done\".txt"]);
    assert_eq!(search("AB"), ["/tmp/ab"], "two letters use the slow way");
    assert!(search("nothing like it").is_empty());
    assert!(
        search("\" OR path : \"").is_empty(),
        "no query syntax gets through"
    );
    assert_eq!(index.search("/tmp/", 1).unwrap().len(), 1, "limit");
    apply(&mut index, vec![gone("/Users/x/Setup.exe")]);
    assert!(index.search("setup", 10).unwrap().is_empty());
}

#[test]
fn similar_contents_are_ranked() {
    let mut index = index();
    let base: Vec<u8> = (0..20_000u32)
        .flat_map(|i| (i.wrapping_mul(2_654_435_761)).to_le_bytes())
        .collect();
    let mut edited = base.clone();
    edited[40_000..40_010].copy_from_slice(b"0123456789");
    let other: Vec<u8> = (0..20_000u32)
        .flat_map(|i| (i.wrapping_mul(1_597_334_677) ^ 77).to_le_bytes())
        .collect();
    apply(
        &mut index,
        vec![
            file("/base", &base),
            file("/edited", &edited),
            file("/other", &other),
        ],
    );
    let hash = hash_reader(&base[..]).unwrap().digests.ssdeep.unwrap();
    let matches = index.similar(&hash, 0).unwrap();
    assert_eq!(matches.len(), 2, "the unrelated file scores zero");
    assert_eq!(matches[0].0, 100);
    assert!((50..100).contains(&matches[1].0), "score {}", matches[1].0);
    assert_eq!(index.similar(&hash, 100).unwrap().len(), 1);
    assert!(index.similar("junk", 0).unwrap().is_empty());
}

#[test]
fn merkle_root_depends_on_state_and_not_on_history() {
    let (mut a, mut b) = (index(), index());
    apply(&mut a, vec![file("/1", b"x"), file("/2", b"y")]);
    apply(
        &mut b,
        vec![
            file("/2", b"old"),
            file("/3", b"z"),
            file("/1", b"x"),
            file("/2", b"y"),
            gone("/3"),
        ],
    );
    let root = a.merkle_root().unwrap();
    assert_eq!(root.0, 2);
    assert_eq!(root, b.merkle_root().unwrap());
    let reason = SkipReason::CloudOnly;
    apply(
        &mut b,
        vec![Event::Skipped {
            path: "/2".into(),
            reason,
        }],
    );
    let hidden = b.merkle_root().unwrap();
    assert_eq!(hidden.0, 2, "unreadable files still count");
    assert_ne!(hidden.1, root.1);
    assert_ne!(file_leaf("/ab", None), file_leaf("/a", Some(b"b")));
}

#[test]
fn paths_are_visited_in_order_and_errors_stop_it() {
    let mut index = index();
    apply(&mut index, vec![file("/b", b""), file("/a", b"")]);
    let mut seen = Vec::new();
    index
        .each_path(|p| {
            seen.push(p);
            Ok(())
        })
        .unwrap();
    assert_eq!(seen, ["/a", "/b"]);
    assert!(
        index
            .each_path(|_| Err(Error::Config("stop".into())))
            .is_err()
    );
}

#[test]
fn scans_are_summarised_once_finished() {
    let mut index = index();
    let start = |scan: &str| Event::ScanStarted {
        scan: scan.into(),
        node: "n".into(),
        version: "0".into(),
        roots: vec![],
    };
    let finish = Event::ScanFinished {
        scan: "s1".into(),
        files: 7,
        merkle_root: "ab".into(),
    };
    apply(&mut index, vec![start("s1")]);
    assert_eq!(index.last_scan().unwrap(), None);
    apply(
        &mut index,
        vec![finish, start("s2"), Event::Note { text: "hi".into() }],
    );
    let last = index.last_scan().unwrap().unwrap();
    assert_eq!(
        (last.id.as_str(), last.started, last.finished, last.files),
        ("s1", 1, 2, 7)
    );
}

#[test]
fn a_bad_record_rolls_the_whole_batch_back() {
    let mut index = index();
    apply(&mut index, vec![file("/ok", b"1")]);
    let Event::File {
        path,
        meta,
        fast,
        mut digests,
        mime,
        tier,
        secret,
    } = file("/bad", b"2")
    else {
        unreachable!()
    };
    digests.sha1 = "zz".into();
    let bad = Event::File {
        path,
        meta,
        fast,
        digests,
        mime,
        tier,
        secret,
    };
    let head = |count| Head {
        count,
        hash: [0; 32],
    };
    let batch = [
        (
            head(2),
            Entry {
                time: 2,
                event: file("/also ok", b"3"),
            },
        ),
        (
            head(3),
            Entry {
                time: 3,
                event: bad,
            },
        ),
    ];
    assert!(index.apply(&batch).is_err());
    assert_eq!(index.file("/also ok").unwrap(), None);
    assert_eq!(index.head().unwrap().unwrap().count, 1);
    index.apply(&[]).unwrap();
    assert_eq!(index.head().unwrap().unwrap().count, 1);
}

#[test]
fn lookups_list_each_program_once_from_its_most_urgent_place() {
    let mut index = index();
    let at = |path: &str, contents: &[u8], urgent: Tier| {
        let mut event = file(path, contents);
        if let Event::File { tier, .. } = &mut event {
            *tier = urgent;
        }
        event
    };
    let key = b"#!/bin/sh\nTOKEN=ghp_abcdefghijABCDEFGHIJ0123456789abcdef\n";
    apply(
        &mut index,
        vec![
            at("/downloads/tool.exe", b"tool", Tier::HotProgram),
            at("/running/tool.exe", b"tool", Tier::Running),
            at("/startup/task.ps1", b"write-host hi", Tier::Startup),
            at("/notes.txt", b"just words", Tier::HotFile),
            at("/deploy.sh", key, Tier::Program),
        ],
    );
    let (ask, withheld) = index.lookup_candidates("vt", 10).unwrap();
    assert_eq!(found(ask), ["/running/tool.exe", "/startup/task.ps1"]);
    assert_eq!(found(withheld), ["/deploy.sh"]);
    assert_eq!(index.lookup_candidates("vt", 1).unwrap().0.len(), 1);
}

#[test]
fn opinions_replace_older_ones_and_end_the_question() {
    use crate::verdict::State;
    let mut index = index();
    apply(&mut index, vec![file("/a.exe", b"program")]);
    let sha256 = index
        .file("/a.exe")
        .unwrap()
        .unwrap()
        .content
        .unwrap()
        .digests
        .sha256;
    let opinion = |source: &str, state, checked| Opinion {
        sha256: sha256.clone(),
        source: source.into(),
        state,
        detail: "3 of 72".into(),
        license: "test".into(),
        checked,
    };
    let newest = opinion("vt", State::Malicious, 3);
    let other = opinion("nsrl", State::Known, 2);
    apply(
        &mut index,
        [
            opinion("vt", State::NotFound, 1),
            newest.clone(),
            other.clone(),
        ]
        .map(Event::Verdict)
        .into(),
    );
    assert_eq!(
        index.opinions(&sha256.to_uppercase()).unwrap(),
        [other, newest]
    );
    assert!(index.opinions("junk").unwrap().is_empty());
    assert!(index.candidates_at("vt", 9, 10).unwrap().0.is_empty());
    assert_eq!(index.candidates_at("circl", 9, 10).unwrap().0.len(), 1);
}

#[test]
fn requests_are_counted_per_source_and_time() {
    let mut index = index();
    let ask = |source: &str| Event::Request {
        source: source.into(),
        subject: "x".into(),
    };
    apply(
        &mut index,
        vec![ask("vt"), ask("vt"), ask("circl"), ask("vt")],
    );
    assert_eq!(index.requests_since("vt", 0).unwrap(), 3);
    assert_eq!(index.requests_since("vt", 2).unwrap(), 2);
    assert_eq!(index.requests_since("nobody", 0).unwrap(), 0);
}

#[test]
fn one_bad_opinion_makes_a_detection() {
    let mut index = index();
    let sha256 = |contents: &[u8]| hash_reader(contents).unwrap().digests.sha256;
    let opinion = |contents: &[u8], source: &str, state| {
        Event::Verdict(Opinion {
            sha256: sha256(contents),
            source: source.into(),
            state,
            detail: String::new(),
            license: String::new(),
            checked: 0,
        })
    };
    let paths = ["/doubtful", "/fine", "/bad", "/bad copy", "/unasked"];
    let contents: [&[u8]; 5] = [b"1", b"2", b"3", b"3", b"4"];
    let mut events: Vec<_> = paths
        .iter()
        .zip(contents)
        .map(|(p, c)| file(p, c))
        .collect();
    events.extend([
        opinion(b"1", "a", State::Suspicious),
        opinion(b"2", "a", State::Known),
        opinion(b"3", "a", State::Malicious),
        opinion(b"3", "b", State::NoDetections),
        opinion(b"gone", "a", State::Malicious),
    ]);
    apply(&mut index, events);
    let all = found(index.detections(10).unwrap());
    assert_eq!(all, ["/bad", "/bad copy", "/doubtful"]);
    assert_eq!(index.detections(1).unwrap().len(), 1);
    let every = index.detections(i64::MAX as usize).unwrap();
    assert_eq!(every.len(), all.len(), "the largest limit means every file");
}

#[test]
fn old_answers_are_asked_again_after_new_questions() {
    let mut index = index();
    let old = hash_reader(&b"old"[..]).unwrap().digests.sha256;
    let answer = |state| {
        Event::Verdict(Opinion {
            sha256: old.clone(),
            source: "vt".into(),
            state,
            detail: String::new(),
            license: String::new(),
            checked: 0,
        })
    };
    apply(&mut index, vec![file("/old.exe", b"old")]);
    for state in State::ALL {
        apply(&mut index, vec![answer(state)]);
        let ask = |now| found(index.candidates_at("vt", 9, now).unwrap().0);
        assert!(ask(state.lasts() - 1).is_empty(), "{state:?}");
        assert_eq!(ask(state.lasts()), ["/old.exe"], "{state:?}");
        let opinion = &index.opinions(&old).unwrap()[0];
        assert!(opinion.is_stale(state.lasts()) && !opinion.is_stale(state.lasts() - 1));
    }
    apply(&mut index, vec![file("/new.exe", b"new")]);
    let both = index.candidates_at("vt", 9, i64::MAX).unwrap().0;
    assert_eq!(found(both), ["/new.exe", "/old.exe"]);
}

#[test]
fn a_late_older_answer_never_replaces_a_newer_one() {
    let mut index = index();
    let sha256 = "ab".repeat(32);
    let answer = |state, checked| {
        Event::Verdict(Opinion {
            sha256: sha256.clone(),
            source: "vt".into(),
            state,
            detail: String::new(),
            license: String::new(),
            checked,
        })
    };
    // The second arrives as record 3, so it can't be from moment 99.
    apply(&mut index, vec![gone("/x"), gone("/y")]);
    apply(&mut index, vec![answer(State::Malicious, 99)]);
    apply(&mut index, vec![answer(State::NoDetections, 2)]);
    let opinion = index.opinions(&sha256).unwrap().remove(0);
    assert_eq!((opinion.state, opinion.checked), (State::Malicious, 3));
    apply(&mut index, vec![answer(State::NoDetections, 5)]);
    assert_eq!(
        index.opinions(&sha256).unwrap()[0].state,
        State::NoDetections
    );
}

#[test]
fn a_gap_in_the_records_is_refused() {
    let mut index = index();
    let at = |count| {
        let hash = [0; 32];
        let event = gone("/x");
        (Head { count, hash }, Entry { time: 0, event })
    };
    assert!(index.apply(&[at(2)]).is_err());
    index.apply(&[at(1)]).unwrap();
    assert!(index.apply(&[at(1)]).is_err());
    assert_eq!(index.head().unwrap().unwrap().count, 1);
}
