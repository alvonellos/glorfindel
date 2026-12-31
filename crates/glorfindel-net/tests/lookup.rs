//! Cache, then server, then peers. 2026-12-31, Claude (for alvonellos).

mod support;
use glorfindel_net::{lookup::MAX_PER_KEY, prelude::*};
use support::*;

fn found(sim: &Sim, i: usize) -> Option<Resolution> {
    sim.events[i].iter().rev().find_map(|e| match e {
        Event::Found { resolution, .. } => Some(resolution.clone()),
        _ => None,
    })
}

fn cluster(seed: u64) -> Sim {
    let mut sim = Sim::new(5, seed);
    sim.run_secs(120);
    sim
}

#[test]
fn an_unknown_file_is_reported_after_server_and_peers() {
    let mut sim = cluster(1);
    sim.lookup(3, key(1));
    sim.run_secs(2);
    assert!(sim.events[3].contains(&Event::Unknown(key(1))));
}

#[test]
fn silence_times_out_to_unknown() {
    let mut sim = cluster(2);
    sim.group[3] = 1;
    sim.lookup(3, key(1));
    sim.run_secs(2);
    assert!(sim.events[3].contains(&Event::Unknown(key(1))));
}

#[test]
fn a_single_computer_answers_unknown_at_once() {
    let mut sim = Sim::new(1, 3);
    sim.step();
    sim.lookup(0, key(1));
    assert!(sim.events[0].contains(&Event::Unknown(key(1))));
}

#[test]
fn the_local_cache_answers_first() {
    let mut sim = cluster(4);
    sim.announce(2, record(1, Verdict::Malicious));
    sim.lookup(2, key(1));
    assert_eq!(found(&sim, 2).unwrap().source, Source::Local);
}

#[test]
fn the_server_answers_for_computers_that_lack_the_record() {
    let mut sim = cluster(5);
    sim.announce(0, record(1, Verdict::Clean));
    let other = (1..5)
        .find(|&i| sim.node(i).cache().get(&key(1)).is_empty())
        .expect("only two computers keep a shard copy");
    sim.lookup(other, key(1));
    sim.run_secs(2);
    let r = found(&sim, other).unwrap();
    assert_eq!(r.source, Source::Server);
    assert_eq!(r.confirmed(&[1 ^ 0xFF; 32]), Some(Verdict::Clean));
    assert_eq!(r.confirmed(&[0; 32]), None, "same sample, different file");
    assert!(!r.alarming());
    assert!(
        !sim.node(other).cache().get(&key(1)).is_empty(),
        "copied locally"
    );
}

#[test]
fn peers_answer_when_the_server_does_not_know() {
    let mut sim = cluster(6);
    // Only node 3 has it: announced while cut off from everyone.
    sim.group[3] = 1;
    sim.announce(3, record(1, Verdict::Malicious));
    sim.group[3] = 0;
    sim.lookup(4, key(1));
    sim.run_secs(2);
    let r = found(&sim, 4).unwrap();
    assert_eq!(r.source, Source::Peer);
    assert!(r.alarming());
}

#[test]
fn only_the_leader_can_call_a_file_clean() {
    let mut sim = cluster(7);
    sim.announce(3, record(1, Verdict::Clean));
    for i in 0..5 {
        for r in sim.node(i).cache().get(&key(1)) {
            assert_eq!(r.verdict, Verdict::Unknown, "node {i}");
        }
    }
}

#[test]
fn a_lying_peer_cannot_lower_an_alarm_but_the_leader_can() {
    let mut sim = cluster(8);
    sim.announce(0, record(1, Verdict::Malicious));
    let clock = sim.clock(0);
    let clean = Message::Announce {
        record: record(1, Verdict::Clean),
    };
    sim.node(0).receive(clock, id(3), clean);
    assert_eq!(
        sim.node(0).cache().get(&key(1))[0].verdict,
        Verdict::Malicious
    );
    sim.announce(0, record(1, Verdict::Clean));
    assert_eq!(sim.node(0).cache().get(&key(1))[0].verdict, Verdict::Clean);
}

#[test]
fn the_server_keeps_everything_and_shards_keep_two_copies() {
    let mut sim = cluster(9);
    for n in 0..40 {
        sim.announce(4, record(n, Verdict::Unknown));
    }
    let mut copies = 0;
    for n in 0..40 {
        assert!(
            !sim.node(0).cache().get(&key(n)).is_empty(),
            "server copy of {n}"
        );
        copies += (1..5)
            .filter(|&i| !sim.node(i).cache().get(&key(n)).is_empty())
            .count();
    }
    assert!(copies < 40 * 4, "not everyone stores everything: {copies}");
    let judged = sim.events[0]
        .iter()
        .filter(|e| matches!(e, Event::Judge(_)))
        .count();
    assert_eq!(judged, 40, "the leader is asked to check each new file");
}

#[test]
fn a_leader_announcing_an_unjudged_file_queues_it_for_judgement() {
    let mut sim = cluster(10);
    sim.announce(0, record(1, Verdict::Unknown));
    assert!(sim.events[0].contains(&Event::Judge(record(1, Verdict::Unknown))));
}

#[test]
fn unsolicited_and_mismatched_answers_are_ignored() {
    let mut sim = cluster(11);
    let clock = sim.clock(2);
    let answer = Message::Answer {
        request: 1,
        records: vec![record(1, Verdict::Clean)],
    };
    assert!(sim.node(2).receive(clock, id(0), answer).is_empty());
    assert!(sim.node(2).cache().get(&key(1)).is_empty());

    let actions = sim.node(2).lookup(clock, key(2));
    let request = actions
        .iter()
        .find_map(|a| match a {
            Action::Send(e) => match e.message {
                Message::Query { request, .. } => Some(request),
                _ => None,
            },
            _ => None,
        })
        .unwrap();
    // Right request number, wrong file.
    let wrong = Message::Answer {
        request,
        records: vec![record(1, Verdict::Clean)],
    };
    sim.node(2).receive(clock, id(0), wrong);
    assert!(sim.node(2).cache().get(&key(1)).is_empty());
}

#[test]
fn one_fast_key_holds_a_bounded_number_of_files() {
    let mut cache = MemCache::default();
    for n in 0..50u8 {
        cache.put(Record {
            key: key(1),
            sha256: [n; 32],
            verdict: Verdict::Unknown,
        });
    }
    assert_eq!(cache.get(&key(1)).len(), MAX_PER_KEY);
    cache.put(Record {
        key: key(1),
        sha256: [0; 32],
        verdict: Verdict::Malicious,
    });
    assert_eq!(cache.get(&key(1))[0].verdict, Verdict::Malicious);
}

#[test]
fn verdicts_are_ordered_by_alarm() {
    assert!(Verdict::Clean < Verdict::Unknown);
    assert!(Verdict::Unknown < Verdict::Suspicious);
    assert!(Verdict::Suspicious < Verdict::Malicious);
    assert_eq!(Verdict::default(), Verdict::Unknown);
}
