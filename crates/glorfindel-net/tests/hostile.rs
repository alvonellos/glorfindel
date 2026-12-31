//! A paired computer that misbehaves. 2026-12-31, Claude (for alvonellos).
//! Why: an independent review showed each of these working before the fixes.

mod support;
use glorfindel_net::{lookup::MAX_PER_KEY, prelude::*};
use support::*;

fn cluster(seed: u64) -> Sim {
    let mut sim = Sim::new(5, seed);
    sim.run_secs(120);
    sim
}

fn beat(term: u64, proof: Vec<(NodeId, Vec<u8>)>) -> Message {
    Message::Beat {
        term,
        sent_ms: 0,
        quota: vec![],
        proof,
    }
}

#[test]
fn a_member_cannot_declare_itself_leader() {
    let mut sim = cluster(1);
    let term = sim.node(1).term();
    let forged = vec![(id(3), vec![0; 64]); 5];
    let own = |t: u64| (id(3), ident(3).sign(&t.to_le_bytes()).to_vec());
    for message in [
        beat(term + 1, vec![]),
        beat(term + 1, forged),
        beat(term, vec![own(term)]),
    ] {
        let clock = sim.clock(1);
        assert!(sim.node(1).receive(clock, id(3), message).is_empty());
        assert_eq!(sim.node(1).leader(), Some(id(0)));
    }
}

#[test]
fn an_absurd_term_is_ignored_and_elections_keep_working() {
    let mut sim = cluster(2);
    for i in 0..5 {
        let clock = sim.clock(i);
        let bad = Message::BeatAck {
            term: u64::MAX,
            sent_ms: 0,
            stored: vec![],
        };
        sim.node(i).receive(clock, id((i + 1) % 5), bad);
        assert!(sim.node(i).term() < 100);
    }
    sim.crash(0);
    sim.run_secs(180);
    assert_eq!(sim.leaders().len(), 1);
}

#[test]
fn junk_records_cannot_shut_out_a_malicious_one() {
    let mut cache = MemCache::default();
    for n in 0..MAX_PER_KEY as u8 {
        cache.put(Record {
            key: key(1),
            sha256: [n; 32],
            verdict: Verdict::Unknown,
        });
    }
    cache.put(record(1, Verdict::Malicious));
    assert!(cache.get(&key(1)).contains(&record(1, Verdict::Malicious)));
}

#[test]
fn unknown_from_the_leader_does_not_erase_a_verdict() {
    let mut sim = cluster(3);
    sim.announce(0, record(1, Verdict::Malicious));
    sim.announce(0, record(1, Verdict::Unknown));
    assert_eq!(
        sim.node(0).cache().get(&key(1))[0].verdict,
        Verdict::Malicious
    );
}

#[test]
fn a_quick_calm_answer_does_not_hide_a_later_alarm() {
    let mut sim = cluster(4);
    let clock = sim.clock(2);
    let actions = sim.node(2).lookup(clock, key(1));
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
    // Server knows nothing, so the peers are asked next.
    let empty = Message::Answer {
        request,
        records: vec![],
    };
    sim.node(2).receive(clock, id(0), empty);
    let answer = |v| Message::Answer {
        request,
        records: vec![record(1, v)],
    };
    assert!(
        sim.node(2)
            .receive(clock, id(3), answer(Verdict::Unknown))
            .is_empty()
    );
    let done = sim
        .node(2)
        .receive(clock, id(4), answer(Verdict::Malicious));
    assert!(done.iter().any(
        |a| matches!(a, Action::Emit(Event::Found { resolution, .. }) if resolution.alarming())
    ));
}

#[test]
fn a_leader_that_slept_stops_acting_at_once() {
    let mut sim = cluster(5);
    // Asleep for ten minutes: the wall clock moved, the monotonic one did not.
    sim.skew[0] = 600_000;
    let clock = sim.clock(0);
    assert!(!sim.node(0).is_leader(clock));
    sim.run_secs(1);
    assert!(sim.events[0].contains(&Event::LostLeadership));
}

/// Found by the audit: A and B still hold a three-computer list while C, D and
/// E hold a five-computer one. Only the old pair may have a server.
#[test]
fn a_half_updated_member_list_cannot_create_a_second_server() {
    let mut old = Sim::new(3, 1);
    old.run_secs(120);
    assert_eq!(old.leaders().len(), 1);
    // C, D and E restart with the new list; A and B are not told.
    let mut new = Sim::new(5, 2);
    for i in 0..5 {
        new.stores[i]
            .save(&Durable {
                activated: (i == 2).then(|| old.roster.digest()),
                ..Durable::default()
            })
            .unwrap();
        new.start(i);
    }
    new.group = vec![1, 2, 0, 0, 0];
    new.run_secs(900);
    assert!(
        new.leaders().is_empty(),
        "three of five, but A and B never switched"
    );
    // Once all five have met, the new list works, also without two of them.
    new.group = vec![0; 5];
    new.run_secs(200);
    assert_eq!(new.leaders().len(), 1);
    new.crash(0);
    new.crash(1);
    new.run_secs(300);
    assert_eq!(new.leaders().len(), 1);
}

#[test]
fn a_calm_cached_record_is_checked_again_with_the_others() {
    let mut sim = cluster(6);
    sim.announce(0, record(1, Verdict::Unknown));
    let holder = (1..5)
        .find(|&i| !sim.node(i).cache().get(&key(1)).is_empty())
        .unwrap();
    // Meanwhile the server learns it is malicious, unheard by the holder.
    sim.group[holder] = 1;
    sim.announce(0, record(1, Verdict::Malicious));
    sim.group[holder] = 0;
    sim.lookup(holder, key(1));
    sim.run_secs(2);
    assert!(
        sim.events[holder]
            .iter()
            .any(|e| matches!(e, Event::Found { resolution, .. } if resolution.alarming()))
    );
}

#[test]
fn a_calm_cached_record_is_used_when_nobody_answers() {
    let mut sim = cluster(7);
    sim.announce(0, record(1, Verdict::Unknown));
    sim.group = vec![0, 1, 2, 3, 4];
    sim.lookup(2, key(1));
    // Whether or not node 2 holds a shard copy, it ends with an answer.
    sim.run_secs(3);
    assert!(
        sim.events[2]
            .iter()
            .any(|e| matches!(e, Event::Found { .. } | Event::Unknown(_)))
    );
}
