//! Tests for `glorfindel net`. NOTE(2026-12-31, Claude for alvonellos): real
//! commands on real sockets on this machine, with a stand-in for the outside
//! sources so that no key or internet is needed.

use super::*;
use clap::Parser;

fn link(port: u16, peers: &[u16]) -> Link {
    Link {
        port,
        find: Find::Broadcast,
        peer: peers
            .iter()
            .map(|p| SocketAddr::from(([127, 0, 0, 1], *p)))
            .collect(),
    }
}

/// A port that was free a moment ago.
fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn command(command: NetCommand, folder: &Path) -> (Result<u8, Error>, String) {
    let (mut out, mut log) = (Vec::new(), Vec::new());
    let code = run(command, folder, &mut out, &mut log);
    let text = String::from_utf8(out).unwrap() + &String::from_utf8(log).unwrap();
    (code, text)
}

fn init(folder: &Path) -> String {
    let (code, text) = command(
        NetCommand::Init {
            name: "desk".into(),
        },
        folder,
    );
    assert_eq!(code.unwrap(), 0);
    let code = text.lines().next().unwrap();
    code.strip_prefix("Invite code: ").unwrap().to_owned()
}

/// A data folder holding one scanned script.
fn scanned(folder: &Path) {
    // Kept apart, because a scan leaves out its own data folder.
    let scripts = tempfile::tempdir().unwrap();
    let files = scripts.path();
    std::fs::write(files.join("run.sh"), "#!/bin/sh\necho hello\n").unwrap();
    let args = crate::Args::parse_from([
        "glorfindel".as_ref(),
        "--data-dir".as_ref(),
        folder.as_os_str(),
        "scan".as_ref(),
        files.as_os_str(),
    ]);
    assert_eq!(
        crate::run(args, &mut Vec::new(), &mut Vec::new()).unwrap(),
        0
    );
}

#[test]
fn two_computers_pair_with_the_invite_code() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let code = init(first.path());
    let port = free_port();
    let path = first.path().to_owned();
    let host = thread::spawn(move || {
        command(
            NetCommand::Invite {
                link: link(port, &[free_port()]),
                seconds: 8,
            },
            &path,
        )
    });
    let (result, text) = command(
        NetCommand::Join {
            code,
            name: "laptop".into(),
            link: link(port, &[port]),
            seconds: 8,
        },
        second.path(),
    );
    assert_eq!(result.unwrap(), 0, "{text}");
    assert!(text.contains("Joined a cluster of 2."));
    let (result, text) = host.join().unwrap();
    assert_eq!(result.unwrap(), 0);
    assert!(text.contains("Added laptop."), "{text}");
    let a = Home(first.path().join("net")).roster().unwrap();
    let b = Home(second.path().join("net")).roster().unwrap();
    assert_eq!(a, b);
}

#[test]
fn init_refuses_to_replace_a_cluster_and_bad_codes_are_refused() {
    let folder = tempfile::tempdir().unwrap();
    init(folder.path());
    let (result, _) = command(NetCommand::Init { name: "x".into() }, folder.path());
    assert!(result.is_err());
    let join = NetCommand::Join {
        code: "nonsense".into(),
        name: "x".into(),
        link: link(1, &[1]),
        seconds: 0,
    };
    assert!(command(join, folder.path()).0.is_err());
}

#[test]
fn inviting_or_joining_with_nobody_there_ends_with_exit_code_one() {
    let folder = tempfile::tempdir().unwrap();
    let code = init(folder.path());
    let invite = NetCommand::Invite {
        link: link(free_port(), &[free_port()]),
        seconds: 1,
    };
    assert_eq!(command(invite, folder.path()).0.unwrap(), 1);
    let other = tempfile::tempdir().unwrap();
    let join = NetCommand::Join {
        code,
        name: "x".into(),
        link: link(free_port(), &[free_port()]),
        seconds: 1,
    };
    assert_eq!(command(join, other.path()).0.unwrap(), 1);
}

#[test]
fn damaged_membership_files_are_reported() {
    let folder = tempfile::tempdir().unwrap();
    init(folder.path());
    let home = Home(folder.path().join("net"));
    for name in ["identity", "roster", "invite"] {
        home.write(name, b"junk").unwrap();
    }
    assert!(home.identity().is_err());
    assert!(home.roster().is_err());
    assert!(home.invite().is_err());
}

#[test]
fn a_lone_leader_asks_about_scanned_programs_and_records_alarms() {
    let folder = tempfile::tempdir().unwrap();
    scanned(folder.path());
    init(folder.path());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let judge: Judge = Arc::new(move |record| {
        seen.lock().unwrap().push(record.sha256);
        Ok(Verdict::Malicious)
    });
    let options = Options {
        link: link(free_port(), &[free_port()]),
        seconds: Some(8),
        snmp: Some((([127, 0, 0, 1], free_port()).into(), "c".into())),
        quick: true,
    };
    let (mut out, mut log) = (Vec::new(), Vec::new());
    let home = Home(folder.path().join("net"));
    take_part(
        &home,
        folder.path(),
        options,
        Some(judge),
        &mut out,
        &mut log,
    )
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("now the server"), "{out}");
    assert!(out.contains("alone"), "{out}");
    assert_eq!(asked.lock().unwrap().len(), 1, "asked once, not again");
    // The alarm reached the ledger.
    let store = Store::open(folder.path()).unwrap();
    let sha256 = hex(&asked.lock().unwrap()[0]);
    let opinions = store.index.opinions(&sha256).unwrap();
    assert!(opinions.iter().any(|o| o.state == State::Malicious));
}

#[test]
fn the_index_answers_only_for_judged_files() {
    let folder = tempfile::tempdir().unwrap();
    scanned(folder.path());
    let record = waiting(folder.path(), &BTreeSet::new()).remove(0);
    let alarms = Rc::new(RefCell::new(Vec::new()));
    let mut cache = IndexCache {
        folder: folder.path().to_owned(),
        heard: MemCache::default(),
        alarms: alarms.clone(),
    };
    assert!(
        cache.get(&record.key).is_empty(),
        "unjudged is still asked about"
    );
    let bad = Record {
        verdict: Verdict::Suspicious,
        ..record.clone()
    };
    cache.put(bad.clone());
    assert_eq!(cache.get(&record.key), [bad]);
    let waiting = std::mem::take(&mut *alarms.borrow_mut());
    // While a scan holds the lock the alarm is kept for later.
    let lock = Store::open(folder.path()).unwrap();
    let waiting = keep_alarms(folder.path(), waiting);
    assert_eq!(waiting.len(), 1);
    drop(lock);
    assert!(keep_alarms(folder.path(), waiting).is_empty());
    assert_eq!(
        cache.indexed(&record.key).unwrap()[0].verdict,
        Verdict::Suspicious
    );
}

#[test]
fn hex_round_trips_and_no_source_means_clean() {
    assert_eq!(unhex(&hex(&[0xAB; 32])), Some([0xAB; 32]));
    assert_eq!(unhex("zz"), None);
    assert_eq!(unhex(&"é".repeat(32)), None);
    for state in [State::Known, State::NoDetections, State::NotFound] {
        assert_eq!(verdict(state), Verdict::Unknown);
    }
    assert!(speed() > 0);
}

/// Every outside source off, so that nothing leaves this computer.
fn offline(folder: &Path) {
    let off = "enabled = false\nlimit = { per_minute = 1, per_day = 1 }\n";
    let settings = format!("[virustotal]\n{off}[circl]\n{off}[malwarebazaar]\n{off}");
    std::fs::write(folder.join("lookup.toml"), settings).unwrap();
}

#[test]
fn the_real_judge_uses_the_local_lists_and_records_the_answer() {
    let folder = tempfile::tempdir().unwrap();
    scanned(folder.path());
    offline(folder.path());
    let record = waiting(folder.path(), &BTreeSet::new()).remove(0);
    let judge = sources(folder.path().to_owned());
    assert_eq!(judge(&record), Ok(Verdict::Unknown));

    let list = folder.path().join("bad.txt");
    std::fs::write(&list, hex(&record.sha256)).unwrap();
    crate::check::import_hashes(folder.path(), &list, "mine", &mut Vec::new())
        .unwrap()
        .unwrap();
    assert_eq!(judge(&record), Ok(Verdict::Malicious));
    let store = Store::open(folder.path()).unwrap();
    let opinions = store.index.opinions(&hex(&record.sha256)).unwrap();
    assert!(opinions.iter().any(|o| o.state == State::Malicious));
}

#[test]
fn the_real_judge_reports_broken_settings() {
    let folder = tempfile::tempdir().unwrap();
    scanned(folder.path());
    let record = waiting(folder.path(), &BTreeSet::new()).remove(0);
    std::fs::write(folder.path().join("lookup.toml"), "not settings").unwrap();
    assert!(sources(folder.path().to_owned())(&record).is_err());
}

/// Runs a lone computer whose lookups go through `judge`; returns its log.
fn run_alone(judge: Judge, seconds: u64) -> String {
    let folder = tempfile::tempdir().unwrap();
    scanned(folder.path());
    init(folder.path());
    let options = Options {
        link: link(free_port(), &[free_port()]),
        seconds: Some(seconds),
        snmp: None,
        quick: true,
    };
    let (mut out, mut log) = (Vec::new(), Vec::new());
    let home = Home(folder.path().join("net"));
    take_part(
        &home,
        folder.path(),
        options,
        Some(judge),
        &mut out,
        &mut log,
    )
    .unwrap();
    String::from_utf8(log).unwrap()
}

#[test]
fn a_failed_lookup_is_logged_and_the_computer_carries_on() {
    let log = run_alone(Arc::new(|_| Err("no answer".into())), 6);
    assert!(log.contains("trying again later: no answer"), "{log}");
}

#[test]
fn a_crashed_lookup_is_logged_and_the_computer_carries_on() {
    let log = run_alone(Arc::new(|_| panic!("deliberate, from a test")), 6);
    assert!(log.contains("Lookup stopped unexpectedly"), "{log}");
}

#[test]
fn running_with_check_asks_the_configured_sources() {
    let folder = tempfile::tempdir().unwrap();
    scanned(folder.path());
    init(folder.path());
    offline(folder.path());
    let (code, text) = command(
        NetCommand::Run {
            link: link(free_port(), &[free_port()]),
            seconds: Some(5),
            check: true,
            snmp: None,
            snmp_community: None,
            quick: true,
        },
        folder.path(),
    );
    assert_eq!(code.unwrap(), 0, "{text}");
    assert!(text.contains("now the server"), "{text}");
    // Every source is off, so nothing is known and nothing went wrong.
    assert!(!text.contains("Lookup"), "{text}");
}

#[test]
fn adding_two_computers_says_how_to_share_the_final_list() {
    let first = tempfile::tempdir().unwrap();
    let code = init(first.path());
    let port = free_port();
    let path = first.path().to_owned();
    let host = thread::spawn(move || {
        let invite = NetCommand::Invite {
            link: link(port, &[free_port()]),
            seconds: 10,
        };
        command(invite, &path)
    });
    for name in ["laptop", "tablet"] {
        let folder = tempfile::tempdir().unwrap();
        let join = NetCommand::Join {
            code: code.clone(),
            name: name.into(),
            link: link(free_port(), &[port]),
            seconds: 5,
        };
        let (result, text) = command(join, folder.path());
        assert_eq!(result.unwrap(), 0, "{name}: {text}");
    }
    let (result, text) = host.join().unwrap();
    assert_eq!(result.unwrap(), 0);
    assert!(text.contains("2 computers added."), "{text}");
    assert!(text.contains("Run `net join` again"), "{text}");
    let members = Home(first.path().join("net")).roster().unwrap();
    assert_eq!(members.members().len(), 3);
}

// The tests below: 2026-12-31, Claude, from the code review of pull request 7.

#[test]
fn a_failed_lookup_is_tried_again() {
    let calls = Arc::new(Mutex::new(0));
    let count = calls.clone();
    let judge: Judge = Arc::new(move |_| {
        let mut calls = count.lock().unwrap();
        *calls += 1;
        if *calls == 1 {
            return Err("busy".into());
        }
        Ok(Verdict::Malicious)
    });
    // The second try also waits for the gap between requests, 17.5 seconds.
    let log = run_alone(judge, 28);
    assert!(log.contains("trying again later: busy"), "{log}");
    assert_eq!(*calls.lock().unwrap(), 2, "again, and then no more: {log}");
}

#[test]
fn files_already_asked_about_do_not_hide_the_rest() {
    let folder = tempfile::tempdir().unwrap();
    scanned(folder.path());
    let all = waiting(folder.path(), &BTreeSet::new());
    let first = all[0].sha256;
    let rest = waiting(folder.path(), &BTreeSet::from([first]));
    assert_eq!(rest.len(), all.len() - 1);
    assert!(rest.iter().all(|r| r.sha256 != first));
}

#[test]
fn a_restart_does_not_push_old_requests_into_the_future() {
    use glorfindel_net::config::QuotaLimits;
    use glorfindel_net::store::{Durable, StateStore};
    let folder = tempfile::tempdir().unwrap();
    init(folder.path());
    let state = folder.path().join("net").join("state");
    let limits = QuotaLimits::default();
    let id = Home(folder.path().join("net")).identity().unwrap().id();
    let mut saved = Durable::default();
    // Long enough ago to matter only for the daily limit.
    let hour_ago = unix_ms() - 3_600_000;
    saved.quota.reserve([1; 16], id, hour_ago, &limits).unwrap();
    FileStore::new(state.clone()).save(&saved).unwrap();
    let (code, text) = command(
        NetCommand::Run {
            link: link(free_port(), &[free_port()]),
            seconds: Some(3),
            check: false,
            snmp: None,
            snmp_community: None,
            quick: true,
        },
        folder.path(),
    );
    assert_eq!(code.unwrap(), 0, "{text}");
    let after = FileStore::new(state).load().unwrap();
    assert_eq!(after.quota.len(), 1);
    assert_eq!(after.quota.wait_ms(unix_ms(), &limits), 0);
}
