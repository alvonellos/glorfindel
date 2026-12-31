//! Smoke test: five real nodes on real sockets on this machine.
//! 2026-12-31, Claude (for alvonellos). Timings are shortened about
//! fiftyfold, but left roomy because unoptimised signature checks are slow.

use glorfindel_net::{
    identity::Identity,
    pairing::Invite,
    prelude::*,
    seal::{MAX_PACKET, SignedCipher},
    udp::{Runner, prepare},
};
use std::{
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

type Run = Runner<MemStore, MemCache, SignedCipher>;

fn cluster(n: u8) -> Vec<Run> {
    let config = NetConfig {
        heartbeat_ms: 400,
        leader_lease_ms: 1_500,
        follower_timeout_ms: 2_000,
        stagger_ms: 300,
        query_timeout_ms: 500,
        ..NetConfig::default()
    };
    let invite = Invite::generate().unwrap();
    let ids: Vec<Identity> = (1..=n).map(|i| Identity::from_seed([i; 32])).collect();
    let members = ids
        .iter()
        .enumerate()
        .map(|(i, k)| Member::new(k.id(), "pc", 100 - i as u32))
        .collect();
    let roster = Roster::new(members, None).unwrap();
    let sockets: Vec<UdpSocket> = (0..n)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    ids.into_iter()
        .zip(sockets)
        .enumerate()
        .map(|(i, (identity, socket))| {
            let started = Instant::now();
            let mut node = Node::new(
                identity.clone(),
                roster.clone(),
                config,
                MemStore::default(),
                MemCache::default(),
                Now::new(0, 0),
            )
            .unwrap();
            node.set_status(Status {
                uptime_secs: 10_000 - i as u64 * 100,
                ..Status::default()
            });
            let sealer =
                SignedCipher::new(identity, invite.cluster_key(), roster.clone(), node.boot());
            let peers = addrs
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, a)| *a)
                .collect();
            Runner::new(node, sealer, socket, peers, started).unwrap()
        })
        .collect()
}

/// Steps every runner until `done` says so, or fails after thirty seconds.
fn drive(runs: &mut [Run], mut done: impl FnMut(&[Run], &[(usize, Event)]) -> bool) {
    let limit = Instant::now() + Duration::from_secs(30);
    let mut events = Vec::new();
    while !done(runs, &events) {
        assert!(Instant::now() < limit, "timed out: {events:?}");
        for (i, run) in runs.iter_mut().enumerate() {
            let new = run.step(Duration::from_millis(5)).unwrap();
            events.extend(new.into_iter().map(|e| (i, e)));
        }
    }
}

fn leaders(runs: &[Run]) -> Vec<usize> {
    (0..runs.len())
        .filter(|&i| runs[i].node.is_leader(runs[i].now()))
        .collect()
}

#[test]
fn five_nodes_elect_share_quota_answer_lookups_and_fail_over() {
    let mut runs = cluster(5);
    let leader_id = runs[0].node.id();
    drive(&mut runs, |r, _| {
        leaders(r) == [0] && r.iter().all(|x| x.node.leader() == Some(leader_id))
    });

    let now = runs[0].now();
    let (grant, actions) = runs[0].node.reserve(now).unwrap();
    runs[0].perform(actions, &mut Vec::new());
    drive(&mut runs, |_, e| {
        e.contains(&(0, Event::QuotaGranted(grant)))
    });

    let record = Record {
        key: FileKey {
            size: 42,
            fast: [1; 32],
        },
        sha256: [2; 32],
        verdict: Verdict::Malicious,
    };
    let now = runs[3].now();
    let actions = runs[3].node.announce(now, record.clone());
    runs[3].perform(actions, &mut Vec::new());
    drive(&mut runs, |r, _| {
        !r[0].node.cache().get(&record.key).is_empty()
    });

    let asker = (1..5)
        .find(|&i| runs[i].node.cache().get(&record.key).is_empty())
        .unwrap();
    let now = runs[asker].now();
    let actions = runs[asker].node.lookup(now, record.key);
    runs[asker].perform(actions, &mut Vec::new());
    drive(&mut runs, |_, e| {
        e.iter().any(|(i, e)| {
            *i == asker && matches!(e, Event::Found { resolution, .. } if resolution.alarming())
        })
    });

    runs.remove(0);
    drive(&mut runs, |r, _| leaders(r).len() == 1);
}

#[test]
fn a_solo_node_leads_over_a_real_socket() {
    let mut runs = cluster(1);
    drive(&mut runs, |r, _| leaders(r) == [0]);
}

#[test]
fn junk_on_the_port_is_ignored() {
    let mut runs = cluster(3);
    let target = runs[0].local_addr().unwrap();
    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    prepare(&attacker).unwrap();
    for size in [0, 1, 4, 100, 60_000] {
        attacker.send_to(&vec![0x47; size], target).unwrap();
    }
    drive(&mut runs, |r, _| leaders(r) == [0]);
}

#[test]
fn the_largest_packet_arrives_whole() {
    let [from, to] = [(); 2].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
    prepare(&from).unwrap();
    to.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let packet: Vec<u8> = (0..MAX_PACKET).map(|i| i as u8).collect();
    let sent = from.send_to(&packet, to.local_addr().unwrap()).unwrap();
    assert_eq!(sent, MAX_PACKET);
    let mut buffer = vec![0; MAX_PACKET];
    let (n, _) = to.recv_from(&mut buffer).unwrap();
    assert!(buffer[..n] == packet[..]);
}
