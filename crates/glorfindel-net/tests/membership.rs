//! Roster arithmetic, pairing, settings, storage and sharding.
//! 2026-12-31, Claude (for alvonellos).

mod support;
use glorfindel_net::{
    config::NetConfig,
    identity::{Identity, verify},
    node::NodeError,
    pairing::{Invite, JoinRequest, PairError},
    prelude::*,
    roster::RosterError,
    shard::owners,
};
use support::{id, ident, key};

fn roster(n: usize) -> Roster {
    Roster::new((0..n).map(|i| Member::new(id(i), "pc", 10)).collect(), None).unwrap()
}

/// The property that rules out two leaders: any two majorities share a member.
#[test]
fn any_two_quorums_overlap_for_one_to_nine_computers() {
    for n in 1..=9 {
        let r = roster(n);
        let sets: Vec<Vec<NodeId>> = (1u32..1 << n)
            .map(|mask| (0..n).filter(|i| mask & (1 << i) != 0).map(id).collect())
            .filter(|s: &Vec<NodeId>| r.is_quorum(s))
            .collect();
        for a in &sets {
            for b in &sets {
                assert!(a.iter().any(|x| b.contains(x)), "{n}: {a:?} {b:?}");
            }
        }
    }
}

#[test]
fn repeated_ids_do_not_count_twice() {
    let r = roster(3);
    assert!(!r.is_quorum(&[id(1), id(1), id(1)]));
    assert!(!r.is_quorum(&[NodeId([50; 32]), id(1)]));
}

#[test]
fn bad_rosters_are_refused() {
    let m = |i| Member::new(id(i), "pc", 1);
    assert_eq!(Roster::new(vec![], None), Err(RosterError::Empty));
    assert_eq!(Roster::new(vec![m(1), m(1)], None), Err(RosterError::BadId));
    let zero = Member::new(NodeId::BROADCAST, "x", 1);
    assert_eq!(Roster::new(vec![zero], None), Err(RosterError::BadId));
    assert_eq!(
        Roster::new(vec![m(1)], Some(id(2))),
        Err(RosterError::UnknownTiebreaker)
    );
}

#[test]
fn a_chosen_tiebreaker_overrides_speed_and_changes_the_digest() {
    let m = |i: usize| Member::new(id(i), "pc", i as u32);
    let by_speed = Roster::new(vec![m(0), m(1)], None).unwrap();
    let chosen = Roster::new(vec![m(1), m(0)], Some(id(0))).unwrap();
    assert_eq!(by_speed.tiebreaker(), id(1));
    assert_eq!(chosen.tiebreaker(), id(0));
    assert_ne!(by_speed.digest(), chosen.digest());
    assert_eq!(
        by_speed.digest(),
        Roster::new(vec![m(1), m(0)], None).unwrap().digest()
    );
    assert_eq!(chosen.members().len(), 2);
    assert_eq!(chosen.get(id(1)).unwrap().speed, 1);
}

#[test]
fn shards_are_stable_balanced_and_move_little_on_removal() {
    let five = roster(5);
    let four = roster(4);
    let mut load = [0u32; 5];
    for n in 0..=255 {
        let before = owners(&five, &key(n), 2);
        assert_eq!(before, owners(&five, &key(n), 2));
        for o in &before {
            load[(0..5).position(|i| id(i) == *o).unwrap()] += 1;
        }
        let after = owners(&four, &key(n), 2);
        for o in before.iter().filter(|o| **o != id(4)) {
            assert!(after.contains(o), "a surviving copy moved");
        }
    }
    assert!(load.iter().all(|l| (60..150).contains(l)), "{load:?}");
}

#[test]
fn invite_codes_round_trip_and_reject_typos() {
    let a = Invite::generate().unwrap();
    assert_ne!(a.code(), Invite::generate().unwrap().code());
    assert_eq!(format!(" {} ", a.code()).parse::<Invite>().unwrap(), a);
    for bad in ["", "abc", &"g".repeat(32), &"é".repeat(16)] {
        assert_eq!(bad.parse::<Invite>(), Err(PairError::BadCode));
    }
    assert_eq!(format!("{a:?}"), "Invite(..)");
    assert_ne!(a.cluster_key(), Invite::from_bytes([0; 16]).cluster_key());
}

#[test]
fn an_altered_join_request_is_refused() {
    let invite = Invite::from_bytes([3; 16]);
    let me = Identity::from_seed(Identity::random_seed().unwrap());
    let good = JoinRequest::new(&me, "laptop", 5, &invite);
    for change in [0, 1, 2] {
        let mut bad = good.clone();
        match change {
            0 => bad.member.speed = u32::MAX,
            1 => bad.member.name.push('!'),
            _ => bad.member.id = id(1),
        }
        assert_eq!(bad.admit(&invite), Err(PairError::BadProof));
    }
}

#[test]
fn signatures_fail_on_malformed_keys() {
    assert!(!verify(NodeId([2; 32]), b"x", &[0; 64]));
    assert!(!verify(NodeId::BROADCAST, b"x", &[0; 64]));
    assert_eq!(format!("{:?}", NodeId([0xAB; 32])), "abababab");
}

#[test]
fn unsafe_settings_are_refused() {
    let d = NetConfig::default();
    let q = |per_minute, per_day| QuotaLimits {
        per_minute,
        per_day,
        ..d.quota
    };
    for bad in [
        NetConfig {
            heartbeat_ms: 0,
            ..d
        },
        NetConfig {
            heartbeat_ms: d.leader_lease_ms,
            ..d
        },
        NetConfig {
            follower_timeout_ms: d.leader_lease_ms,
            ..d
        },
        NetConfig { stagger_ms: 0, ..d },
        NetConfig { replicas: 0, ..d },
        NetConfig {
            quota: q(4, 0),
            ..d
        },
        NetConfig {
            quota: q(4, 5000),
            ..d
        },
        NetConfig {
            quota: q(0, 500),
            ..d
        },
    ] {
        let e = bad.validate().unwrap_err();
        assert!(e.to_string().starts_with("invalid configuration"));
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("glf-{name}-{}", std::process::id()))
}

#[test]
fn file_store_starts_empty_and_round_trips() {
    let path = scratch("store");
    let _ = std::fs::remove_file(&path);
    let mut store = FileStore::new(path.clone());
    assert_eq!(store.load().unwrap(), Durable::default());
    let state = Durable {
        boot: 2,
        term: 9,
        voted_for: Some(id(1)),
        ..Durable::default()
    };
    store.save(&state).unwrap();
    assert_eq!(store.load().unwrap(), state);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_damaged_state_file_stops_the_node() {
    let path = scratch("damaged");
    std::fs::write(&path, [0xFF; 3]).unwrap();
    let result = Node::new(
        ident(0),
        roster(1),
        NetConfig::default(),
        FileStore::new(path.clone()),
        MemCache::default(),
        Now::new(0, 0),
    );
    assert!(matches!(result, Err(NodeError::Storage(_))));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_node_outside_the_roster_or_with_bad_settings_cannot_start() {
    let make = |me, config| {
        Node::new(
            ident(me),
            roster(1),
            config,
            MemStore::default(),
            MemCache::default(),
            Now::new(0, 0),
        )
        .err()
        .map(|e| e.to_string())
    };
    assert!(make(7, NetConfig::default()).unwrap().contains("roster"));
    let bad = NetConfig {
        replicas: 0,
        ..NetConfig::default()
    };
    assert!(make(0, bad).unwrap().contains("replica"));
}
