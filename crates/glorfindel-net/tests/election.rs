//! Who leads, and when. 2026-12-31, Claude (for alvonellos).

mod support;
use glorfindel_net::prelude::*;
use support::*;

#[test]
fn a_single_computer_leads_at_once() {
    let mut sim = Sim::new(1, 1);
    sim.step();
    assert_eq!(sim.leaders(), [0]);
    sim.run_secs(3600);
    assert_eq!(sim.leaders(), [0]);
    assert_eq!(
        sim.events[0],
        [Event::BecameLeader { term: 1 }, Event::Alone]
    );
}

#[test]
fn longest_uptime_wins_for_every_cluster_size() {
    for n in 2..=7 {
        let mut sim = Sim::new(n, n as u64);
        sim.run_secs(120);
        assert_eq!(sim.leaders(), [0], "{n} computers");
        for i in 1..n {
            assert_eq!(sim.node(i).leader(), Some(id(0)));
        }
    }
}

#[test]
fn nobody_leads_before_listening_for_a_minute() {
    let mut sim = Sim::new(5, 2);
    sim.run_secs(59);
    assert!(sim.leaders().is_empty());
}

#[test]
fn speed_breaks_an_uptime_tie() {
    let mut sim = Sim::new(5, 3);
    for i in 0..5 {
        sim.node(i).set_status(Status {
            uptime_secs: 500,
            ..Status::default()
        });
    }
    sim.run_secs(120);
    assert_eq!(sim.leaders(), [0], "node 0 has the highest speed score");
}

#[test]
fn a_dead_leader_is_replaced_by_the_next_in_line() {
    let mut sim = Sim::new(5, 4);
    sim.run_secs(120);
    sim.crash(0);
    sim.run_secs(120);
    assert_eq!(sim.leaders(), [1]);
}

#[test]
fn a_returning_computer_does_not_take_over() {
    let mut sim = Sim::new(5, 5);
    sim.run_secs(120);
    sim.crash(0);
    sim.run_secs(120);
    let term = sim.node(1).term();
    sim.start(0);
    sim.run_secs(300);
    assert_eq!(sim.leaders(), [1], "no needless change of server");
    assert_eq!(sim.node(0).leader(), Some(id(1)));
    assert_eq!(sim.node(1).term(), term);
}

#[test]
fn an_isolated_computer_does_not_disrupt_after_healing() {
    let mut sim = Sim::new(5, 6);
    sim.run_secs(120);
    let term = sim.node(0).term();
    sim.group[4] = 1;
    sim.run_secs(1800);
    assert_eq!(sim.node(4).term(), term, "pre-vote stops term inflation");
    sim.group[4] = 0;
    sim.run_secs(60);
    assert_eq!(sim.leaders(), [0]);
    assert_eq!(sim.node(0).term(), term);
}

#[test]
fn only_the_majority_side_of_a_split_has_a_leader() {
    let mut sim = Sim::new(5, 7);
    sim.run_secs(120);
    sim.group = vec![1, 1, 0, 0, 0];
    sim.run_secs(300);
    assert_eq!(sim.leaders(), [2]);
    assert!(sim.events[0].contains(&Event::LostLeadership));
}

#[test]
fn even_split_is_decided_by_the_tiebreaker() {
    // Four computers, two and two: the side with node 0 has 3 of 5 votes.
    let mut sim = Sim::new(4, 8);
    sim.group = vec![0, 0, 1, 1];
    sim.run_secs(300);
    assert_eq!(sim.leaders(), [0]);
    sim.group = vec![1, 0, 0, 1];
    sim.run_secs(600);
    assert_eq!(sim.leaders().len(), 1);
    assert!([0, 3].contains(&sim.leaders()[0]));
}

#[test]
fn in_duo_mode_only_the_faster_computer_can_lead_alone() {
    let mut sim = Sim::new(2, 9);
    sim.run_secs(120);
    sim.crash(1);
    sim.run_secs(600);
    assert_eq!(sim.leaders(), [0]);

    let mut sim = Sim::new(2, 10);
    sim.run_secs(120);
    sim.crash(0);
    sim.run_secs(600);
    assert!(
        sim.leaders().is_empty(),
        "it cannot tell a crash from a cut cable"
    );
}

#[test]
fn a_minority_never_leads() {
    let mut sim = Sim::new(5, 11);
    for i in 2..5 {
        sim.crash(i);
    }
    sim.run_secs(600);
    assert!(sim.leaders().is_empty());
}

#[test]
fn restart_of_the_whole_cluster_raises_the_term() {
    let mut sim = Sim::new(3, 12);
    sim.run_secs(120);
    let term = sim.node(0).term();
    for i in 0..3 {
        sim.crash(i);
    }
    for i in 0..3 {
        sim.start(i);
    }
    sim.run_secs(120);
    assert_eq!(sim.leaders(), [0]);
    assert!(sim.node(0).term() > term);
    assert!(sim.node(0).boot() > 1_000_000, "never below the clock");
}

#[test]
fn a_broken_disk_keeps_a_computer_from_voting() {
    let mut sim = Sim::new(3, 13);
    for store in &sim.stores[1..] {
        store
            .broken
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    sim.run_secs(600);
    assert!(sim.leaders().is_empty());
    assert!(
        sim.events
            .iter()
            .flatten()
            .any(|e| matches!(e, Event::StorageFailed(_)))
    );
}

#[test]
fn wall_clocks_that_disagree_only_raise_a_warning() {
    let mut sim = Sim::new(3, 14);
    sim.skew = vec![0, 3_600_000, -3_600_000];
    sim.run_secs(300);
    assert_eq!(sim.leaders(), [0]);
    assert!(
        sim.events[0].iter().any(
            |e| matches!(e, Event::ClockDrift { offset_ms, .. } if offset_ms.abs() > 3_000_000)
        )
    );
}

#[test]
fn status_reaches_every_peer() {
    let mut sim = Sim::new(3, 15);
    let status = Status {
        uptime_secs: 9,
        files_caught: 4,
        open_sockets: vec!["127.0.0.1:80".parse().unwrap(); 100],
        ..Status::default()
    };
    sim.node(2).set_status(status);
    sim.run_secs(60);
    let seen = sim.node(0).peer_status(id(2)).unwrap();
    assert_eq!(seen.files_caught, 4);
    assert_eq!(seen.open_sockets.len(), 32, "socket list is capped");
}

#[test]
fn strangers_and_echoes_are_ignored() {
    let mut sim = Sim::new(3, 16);
    let clock = sim.clock(0);
    let stranger = NodeId([99; 32]);
    let message = Message::RequestVote { term: 50 };
    assert!(
        sim.node(0)
            .receive(clock, stranger, message.clone())
            .is_empty()
    );
    assert!(sim.node(0).receive(clock, id(0), message).is_empty());
    assert_eq!(sim.node(0).term(), 0);
}

#[test]
fn a_second_vote_in_the_same_term_is_refused_even_after_a_restart() {
    let mut sim = Sim::new(3, 17);
    sim.now = 100_000; // past the listening period
    let ask = Message::RequestVote { term: 1 };
    let vote = |actions: Vec<Action>| {
        actions.into_iter().find_map(|a| match a {
            Action::Send(e) => match e.message {
                Message::Vote { granted, .. } => Some(granted),
                _ => None,
            },
            _ => None,
        })
    };
    let clock = sim.clock(2);
    assert_eq!(
        vote(sim.node(2).receive(clock, id(0), ask.clone())),
        Some(true)
    );
    sim.crash(2);
    sim.start(2);
    sim.now += 100_000;
    let clock = sim.clock(2);
    assert_eq!(
        vote(sim.node(2).receive(clock, id(1), ask.clone())),
        Some(false)
    );
    assert_eq!(vote(sim.node(2).receive(clock, id(0), ask)), Some(true));
}

/// The main safety test: random splits, crashes, loss, delay and clock error.
/// `Sim::check` fails the moment two computers hold a lease together.
#[test]
fn chaos_never_produces_two_leaders_or_overspends() {
    for seed in 0..150 {
        let n = 2 + (seed % 5) as usize;
        let mut sim = Sim::new(n, seed);
        sim.max_delay = [0, 500, 5_000, 30_000][(seed % 4) as usize];
        sim.drop_percent = seed % 30;
        for i in 0..n {
            sim.skew[i] = sim.rng.below(7_200_000) as i64 - 3_600_000;
        }
        for _ in 0..40 {
            match sim.rng.below(6) {
                0 => (0..n).for_each(|i| sim.group[i] = sim.rng.below(2) as u8),
                1 => sim.group = vec![0; n],
                2 => {
                    let i = sim.rng.below(n as u64) as usize;
                    sim.crash(i);
                }
                3 => (0..n).for_each(|i| {
                    if sim.nodes[i].is_none() {
                        sim.start(i);
                    }
                }),
                _ => {}
            }
            for _ in 0..sim.rng.below(12) {
                sim.run_secs(10);
                sim.try_reserve();
            }
        }
        check_limits(&sim.grants, &sim.config.quota, seed);

        // After the trouble ends the cluster must recover.
        sim.group = vec![0; n];
        sim.drop_percent = 0;
        sim.max_delay = 0;
        for i in 0..n {
            if sim.nodes[i].is_none() {
                sim.start(i);
            }
        }
        sim.run_secs(600);
        assert_eq!(sim.leaders().len(), 1, "no recovery, seed {seed}");
    }
}

/// Every granted call, by true simulated time, stays inside the limits.
fn check_limits(grants: &[u64], limits: &QuotaLimits, seed: u64) {
    for (i, &t) in grants.iter().enumerate() {
        let minute = grants[i..].iter().filter(|g| **g < t + 60_000).count();
        assert!(
            minute <= limits.per_minute as usize,
            "seed {seed}: {minute} in a minute"
        );
        let day = grants[i..].iter().filter(|g| **g < t + 86_400_000).count();
        assert!(
            day <= limits.per_day as usize,
            "seed {seed}: {day} in a day"
        );
    }
}
