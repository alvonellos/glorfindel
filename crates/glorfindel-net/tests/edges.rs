//! Late, stale, odd and failing inputs. 2026-12-31, Claude (for alvonellos).
//! Why: these are the branches coverage showed no other test reaching.

mod support;
use glorfindel_net::{message::Envelope, prelude::*, quota::WireEntry};
use support::*;

fn cluster(n: usize, seed: u64) -> Sim {
    let mut sim = Sim::new(n, seed);
    sim.run_secs(120);
    sim
}

/// The messages a node wants sent.
fn sent(actions: &[Action]) -> Vec<&Envelope> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(e) => Some(e),
            Action::Emit(_) => None,
        })
        .collect()
}

fn break_disk(sim: &Sim, i: usize) {
    sim.stores[i]
        .broken
        .store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Takes a fresh node through pre-vote into candidacy and returns its term.
fn make_candidate(sim: &mut Sim) -> u64 {
    sim.now = 100_000;
    let clock = sim.clock(0);
    sim.node(0).tick(clock);
    let term = sim.node(0).term() + 1;
    let asked = sim
        .node(0)
        .receive(clock, id(1), Message::PreVoteGranted { term });
    assert!(asked.is_empty(), "two of five is not enough");
    let asked = sim
        .node(0)
        .receive(clock, id(2), Message::PreVoteGranted { term });
    assert!(
        sent(&asked)
            .iter()
            .any(|e| e.message == Message::RequestVote { term })
    );
    term
}

fn vote(sim: &Sim, voter: usize, term: u64, granted: bool) -> Message {
    let ballot = [
        &b"glorfindel-net v1 ballot"[..],
        &sim.roster.digest(),
        &term.to_le_bytes(),
        &id(0).0,
    ]
    .concat();
    Message::Vote {
        term,
        granted,
        quota: vec![],
        signature: ident(voter).sign(&ballot).to_vec(),
    }
}

#[test]
fn properly_signed_votes_elect_and_refusals_do_not() {
    let mut sim = Sim::new(5, 1);
    let term = make_candidate(&mut sim);
    let clock = sim.clock(0);
    for voter in 1..5 {
        let refusal = vote(&sim, voter, term, false);
        sim.node(0).receive(clock, id(voter), refusal);
    }
    assert!(!sim.node(0).is_leader(clock));
    for voter in 1..3 {
        let yes = vote(&sim, voter, term, true);
        sim.node(0).receive(clock, id(voter), yes);
    }
    assert!(sim.node(0).is_leader(clock));
}

#[test]
fn a_vote_with_someone_elses_signature_does_not_count() {
    let mut sim = Sim::new(5, 2);
    let term = make_candidate(&mut sim);
    let clock = sim.clock(0);
    for claimed in 1..5 {
        let forged = vote(&sim, 4, term, true); // all signed by node 4
        sim.node(0).receive(clock, id(claimed), forged);
    }
    assert!(!sim.node(0).is_leader(clock));
}

#[test]
fn votes_that_arrive_after_the_lease_would_have_ended_are_useless() {
    let mut sim = Sim::new(5, 3);
    let term = make_candidate(&mut sim);
    sim.now += 55_000;
    let clock = sim.clock(0);
    for voter in 1..3 {
        let yes = vote(&sim, voter, term, true);
        sim.node(0).receive(clock, id(voter), yes);
    }
    assert!(!sim.node(0).is_leader(clock));
}

#[test]
fn a_candidate_that_learns_of_a_newer_term_withdraws() {
    let mut sim = Sim::new(5, 4);
    let term = make_candidate(&mut sim);
    let clock = sim.clock(0);
    let newer = vote(&sim, 1, term + 3, false);
    sim.node(0).receive(clock, id(1), newer);
    assert_eq!(sim.node(0).term(), term + 3);
}

#[test]
fn a_disk_that_fails_at_the_moment_of_campaigning_stops_the_campaign() {
    let mut sim = Sim::new(5, 5);
    sim.now = 100_000;
    let clock = sim.clock(0);
    sim.node(0).tick(clock);
    break_disk(&sim, 0);
    for peer in 1..3 {
        let actions = sim
            .node(0)
            .receive(clock, id(peer), Message::PreVoteGranted { term: 1 });
        assert!(sent(&actions).is_empty());
    }
}

#[test]
fn a_follower_that_cannot_save_does_not_acknowledge() {
    let mut sim = cluster(3, 6);
    break_disk(&sim, 1);
    sim.run_secs(20);
    sim.stores[2]
        .broken
        .store(true, std::sync::atomic::Ordering::SeqCst);
    sim.run_secs(120);
    assert!(
        sim.leaders().is_empty(),
        "no acknowledgements, so the lease ran out"
    );
}

#[test]
fn a_stale_leader_is_told_the_newer_term_and_steps_down() {
    let mut sim = cluster(3, 7);
    let term = sim.node(0).term();
    let clock = sim.clock(1);
    let stale = Message::Beat {
        term: term - 1,
        sent_ms: 5,
        quota: vec![],
        proof: vec![],
    };
    let reply = sim.node(1).receive(clock, id(2), stale);
    assert!(matches!(
        sent(&reply)[0].message,
        Message::BeatAck { term: t, .. } if t == term
    ));

    let clock = sim.clock(0);
    let newer = Message::BeatAck {
        term: term + 1,
        sent_ms: 0,
        stored: vec![],
    };
    let actions = sim.node(0).receive(clock, id(1), newer);
    assert!(actions.contains(&Action::Emit(Event::LostLeadership)));
}

#[test]
fn an_acknowledgement_from_the_future_does_not_extend_the_lease() {
    let mut sim = cluster(3, 8);
    let term = sim.node(0).term();
    sim.group = vec![1, 0, 0];
    let clock = sim.clock(0);
    let early = Message::BeatAck {
        term,
        sent_ms: u64::MAX,
        stored: vec![[1; 16]],
    };
    for peer in 1..3 {
        sim.node(0).receive(clock, id(peer), early.clone());
    }
    sim.run_secs(60);
    assert!(!sim.leaders().contains(&0));
}

#[test]
fn a_late_or_repeated_answer_changes_nothing() {
    let mut sim = cluster(3, 9);
    sim.lookup(2, key(1));
    sim.run_secs(3);
    let clock = sim.clock(2);
    let late = Message::Answer {
        request: 0,
        records: vec![record(1, Verdict::Malicious)],
    };
    assert!(sim.node(2).receive(clock, id(1), late).is_empty());
}

#[test]
fn the_leader_asks_the_peers_directly() {
    let mut sim = cluster(3, 10);
    let clock = sim.clock(0);
    let actions = sim.node(0).lookup(clock, key(1));
    assert_eq!(sent(&actions)[0].to, NodeId::BROADCAST);
}

#[test]
fn calm_answers_are_returned_when_the_deadline_passes() {
    let mut sim = cluster(5, 11);
    let clock = sim.clock(2);
    let actions = sim.node(2).lookup(clock, key(1));
    let Message::Query { request, .. } = sent(&actions)[0].message else {
        panic!("expected a query")
    };
    let empty = Message::Answer {
        request,
        records: vec![],
    };
    sim.node(2).receive(clock, id(0), empty);
    let calm = Message::Answer {
        request,
        records: vec![record(1, Verdict::Unknown)],
    };
    sim.node(2).receive(clock, id(3), calm);
    sim.now += 1_000;
    let clock = sim.clock(2);
    let done = sim.node(2).tick(clock);
    assert!(done.iter().any(|a| matches!(
        a,
        Action::Emit(Event::Found { resolution, .. }) if resolution.source == Source::Peer
    )));
}

#[test]
fn too_many_outstanding_lookups_are_answered_unknown() {
    let mut sim = cluster(3, 12);
    let clock = sim.clock(1);
    for n in 0..4096u64 {
        let k = FileKey {
            size: n,
            fast: [0; 32],
        };
        assert!(!sent(&sim.node(1).lookup(clock, k)).is_empty());
    }
    let over = sim.node(1).lookup(clock, key(9));
    assert_eq!(over, [Action::Emit(Event::Unknown(key(9)))]);
}

#[test]
fn expired_quota_in_a_beat_is_not_kept() {
    let mut sim = cluster(3, 13);
    let term = sim.node(0).term();
    let clock = sim.clock(1);
    let ancient = Message::Beat {
        term,
        sent_ms: 1,
        quota: vec![WireEntry {
            id: [9; 16],
            age_ms: u64::MAX,
            by: id(0),
        }],
        proof: vec![],
    };
    sim.node(1).receive(clock, id(0), ancient);
    assert!(sim.stores[1].load().unwrap().quota.is_empty());
}
