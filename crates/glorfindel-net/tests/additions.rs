//! Certificates, carrying on alone, pairing over the network and SNMP.
//! 2026-12-31, Claude (for alvonellos). Why: alvonellos's answers to the backlog.

mod support;
use glorfindel_net::{
    cert::{Certificate, LIFETIME_MS, SKEW_MS},
    identity::Identity,
    message::Envelope,
    pairing::{Invite, JoinRequest, MAX_NAME, PairError, Welcome},
    prelude::*,
    seal::{SealError, Sealer, SignedCipher},
    snmp,
    udp::{Discovery, Runner, join},
};
use std::{
    net::UdpSocket,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use support::*;

// --- certificates ---------------------------------------------------------

#[test]
fn a_certificate_cannot_be_altered_or_stretched() {
    let owner = ident(0);
    let good = Certificate::issue(&owner, id(1), 5_000);
    assert!(good.authentic());
    for change in 0..4 {
        let mut bad = good.clone();
        match change {
            0 => bad.subject = id(2),
            1 => bad.session = id(2),
            2 => bad.not_before_ms += 1,
            _ => bad.not_after_ms += LIFETIME_MS,
        }
        assert!(!bad.authentic(), "change {change}");
    }
}

#[test]
fn the_validity_window_allows_for_wrong_clocks() {
    let issued = 10 * LIFETIME_MS;
    let cert = Certificate::issue(&ident(0), id(1), issued);
    assert!(cert.valid_at(issued - SKEW_MS));
    assert!(!cert.valid_at(issued - SKEW_MS - 1));
    assert!(cert.valid_at(issued + LIFETIME_MS + SKEW_MS));
    assert!(!cert.due_for_renewal(issued));
    assert!(cert.due_for_renewal(issued + LIFETIME_MS / 2));
    assert!(cert.due_for_renewal(issued - 1), "clock went back");
}

fn pair_of_rosters() -> Roster {
    Roster::new((0..2).map(|i| Member::new(id(i), "pc", 1)).collect(), None).unwrap()
}

static SENDER_CLOCK: AtomicU64 = AtomicU64::new(1_000_000_000);

fn sender_clock() -> u64 {
    SENDER_CLOCK.load(Ordering::SeqCst)
}

fn late_clock() -> u64 {
    1_000_000_000 + 3 * LIFETIME_MS
}

fn sender_time() -> u64 {
    1_000_000_000
}

#[test]
fn expired_certificates_are_refused_and_sessions_are_renewed() {
    let hello = Envelope {
        to: NodeId::BROADCAST,
        message: Message::PreVote { term: 1 },
    };
    let cipher = |i, clock: fn() -> u64| {
        SignedCipher::new(ident(i), [4; 32], pair_of_rosters(), 1).with_clock(clock)
    };
    let mut sender = cipher(0, sender_clock);
    let first = sender.seal(&hello).unwrap();
    assert_eq!(cipher(1, late_clock).open(&first), Err(SealError::Expired));
    let mut receiver = cipher(1, sender_time);
    receiver.open(&first).unwrap();
    // A day later the sender has a new certificate, which a receiver whose
    // clock has moved on as well accepts.
    SENDER_CLOCK.store(late_clock(), Ordering::SeqCst);
    let renewed = sender.seal(&hello).unwrap();
    cipher(1, late_clock).open(&renewed).unwrap();
}

// --- alone ----------------------------------------------------------------

#[test]
fn after_five_minutes_of_silence_a_computer_says_it_is_alone() {
    let mut sim = Sim::new(3, 1);
    sim.group = vec![0, 1, 2];
    sim.run_secs(299);
    assert!(!sim.events[0].contains(&Event::Alone));
    sim.run_secs(2);
    let alone = |sim: &Sim| sim.events[0].iter().filter(|e| **e == Event::Alone).count();
    assert_eq!(alone(&sim), 1);
    sim.run_secs(600);
    assert_eq!(alone(&sim), 1, "said once");

    sim.group = vec![0; 3];
    sim.run_secs(120);
    assert!(sim.events[0].contains(&Event::NoLongerAlone));
    assert_eq!(sim.leaders().len(), 1, "and the cluster forms");
}

#[test]
fn a_lone_computer_keeps_sending_heartbeats() {
    let mut sim = Sim::new(1, 2);
    sim.step();
    sim.now += 30_000;
    let clock = sim.clock(0);
    let actions = sim.node(0).tick(clock);
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Send(Envelope {
            message: Message::Status(_),
            ..
        })
    )));
}

#[test]
fn the_alone_delay_cannot_be_shorter_than_the_follower_timeout() {
    let bad = NetConfig {
        alone_after_ms: 1,
        ..NetConfig::default()
    };
    assert!(bad.validate().is_err());
}

// --- pairing over the network ---------------------------------------------

#[test]
fn datagrams_round_trip_and_reject_tampering() {
    let invite = Invite::from_bytes([9; 16]);
    let request = JoinRequest::new(&ident(1), "laptop", 7, &invite);
    let bytes = request.to_datagram();
    assert_eq!(JoinRequest::from_datagram(&bytes), Some(request));
    assert_eq!(JoinRequest::from_datagram(&bytes[1..]), None);
    assert_eq!(JoinRequest::from_datagram(b"GLFJ\xff"), None);
    let long = "x".repeat(MAX_NAME + 1);
    let long = JoinRequest::new(&ident(1), &long, 7, &invite);
    assert_eq!(JoinRequest::from_datagram(&long.to_datagram()), None);

    let welcome = Welcome::new(&pair_of_rosters(), &invite).to_datagram();
    assert!(Welcome::open(&welcome, &invite).is_ok());
    let other = Invite::from_bytes([8; 16]);
    assert_eq!(Welcome::open(&welcome, &other), Err(PairError::BadProof));
    for i in 0..welcome.len() {
        let mut bad = welcome.clone();
        bad[i] ^= 1;
        assert!(Welcome::open(&bad, &invite).is_err(), "byte {i}");
    }
}

#[test]
fn a_newcomer_is_admitted_over_a_real_socket() {
    let invite = Invite::generate().unwrap();
    let host = Member::new(id(0), "desk", 9);
    let roster = Roster::new(vec![host.clone()], None).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let node = Node::new(
        ident(0),
        roster.clone(),
        NetConfig::default(),
        MemStore::default(),
        MemCache::default(),
        Now::new(0, 0),
    )
    .unwrap();
    let sealer = SignedCipher::new(ident(0), invite.cluster_key(), roster, node.boot());
    let mut runner = Runner::new(node, sealer, socket, vec![], Instant::now()).unwrap();
    runner.accept_joins(Some(invite.clone()));

    let request = JoinRequest::new(&Identity::from_seed([2; 32]), "laptop", 5, &invite);
    let code = invite.clone();
    let newcomer = std::thread::spawn(move || {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        join(
            &socket,
            &[address],
            &request,
            &code,
            Duration::from_secs(20),
        )
        .unwrap()
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    let member = loop {
        assert!(Instant::now() < deadline, "no join request arrived");
        let events = runner.step(Duration::from_millis(20)).unwrap();
        if let Some(Event::JoinRequested(m)) = events
            .into_iter()
            .find(|e| matches!(e, Event::JoinRequested(_)))
        {
            break m;
        }
    };
    assert_eq!(member.name, "laptop");
    let bigger = Roster::new(vec![host, member.clone()], None).unwrap();
    assert!(!runner.welcome(id(3), &bigger).unwrap(), "never asked");
    assert!(runner.welcome(member.id, &bigger).unwrap());
    assert_eq!(newcomer.join().unwrap(), Some(bigger.clone()));

    runner.accept_joins(None);
    assert!(!runner.welcome(member.id, &bigger).unwrap());
}

#[test]
fn joining_gives_up_when_nobody_answers() {
    let invite = Invite::from_bytes([1; 16]);
    let request = JoinRequest::new(&ident(1), "laptop", 1, &invite);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let nobody = socket.local_addr().unwrap(); // hears only itself
    let result = join(
        &socket,
        &[nobody],
        &request,
        &invite,
        Duration::from_millis(600),
    );
    assert_eq!(result.unwrap(), None);
}

#[test]
fn discovery_modes_choose_their_targets() {
    assert_eq!(
        Discovery::Broadcast.targets(5)[0].to_string(),
        "255.255.255.255:5"
    );
    assert_eq!(
        Discovery::Multicast.targets(5)[0].to_string(),
        "239.255.71.70:5"
    );
    assert_eq!(Discovery::Both.targets(5).len(), 2);
    assert!(Discovery::Broadcast.open(0).unwrap().broadcast().unwrap());
}

// --- SNMP -------------------------------------------------------------------

/// Builds a v2c request for one object, the way a monitoring tool would.
fn request(kind: u8, community: &str, oid: &[u8]) -> Vec<u8> {
    let tlv = |tag: u8, v: &[u8]| [&[tag, v.len() as u8][..], v].concat();
    let binding = tlv(0x30, &[tlv(0x06, oid), tlv(0x05, &[])].concat());
    let pdu = [
        tlv(0x02, &[42]),
        tlv(0x02, &[0]),
        tlv(0x02, &[0]),
        tlv(0x30, &binding),
    ]
    .concat();
    let message = [
        tlv(0x02, &[1]),
        tlv(0x04, community.as_bytes()),
        tlv(kind, &pdu),
    ]
    .concat();
    tlv(0x30, &message)
}

/// 1.3.6.1.3.5717 as it appears on the wire.
const ROOT: [u8; 6] = [0x2B, 6, 1, 3, 0xAC, 0x55];

fn status() -> Status {
    Status {
        files_scanned: 1_234,
        ..Status::default()
    }
}

#[test]
fn get_returns_a_statistic() {
    let oid = [&ROOT[..], &[3, 0]].concat();
    let reply = snmp::respond(&request(0xA0, "s3cret", &oid), "s3cret", &status()).unwrap();
    assert!(reply.ends_with(&[0x46, 2, 0x04, 0xD2]), "{reply:x?}");
}

#[test]
fn getnext_walks_the_table_and_then_ends() {
    let mut oid = ROOT.to_vec();
    let mut seen = 0;
    loop {
        let reply = snmp::respond(&request(0xA1, "c", &oid), "c", &status()).unwrap();
        if reply.ends_with(&[0x82, 0]) {
            break;
        }
        seen += 1;
        oid = [&ROOT[..], &[seen, 0]].concat();
        assert!(seen <= 8);
    }
    assert_eq!(seen, 8);
}

#[test]
fn wrong_community_writes_and_bulk_requests_get_no_answer() {
    let oid = [&ROOT[..], &[1, 0]].concat();
    let ask = |kind, community| snmp::respond(&request(kind, community, &oid), "right", &status());
    assert!(ask(0xA0, "right").is_some());
    assert!(ask(0xA0, "wrong").is_none());
    assert!(ask(0xA3, "right").is_none(), "set");
    assert!(ask(0xA5, "right").is_none(), "bulk");
    assert!(snmp::respond(&request(0xA0, "", &oid), "", &status()).is_none());
}

#[test]
fn garbage_and_truncation_never_panic() {
    let oid = [&ROOT[..], &[1, 0]].concat();
    let good = request(0xA0, "c", &oid);
    for end in 0..good.len() {
        assert!(snmp::respond(&good[..end], "c", &status()).is_none());
    }
    let mut rng = Rng::new(7);
    for _ in 0..20_000 {
        let mut bytes = good.clone();
        for _ in 0..1 + rng.below(4) {
            let i = rng.below(bytes.len() as u64) as usize;
            bytes[i] = rng.below(256) as u8;
        }
        let _ = snmp::respond(&bytes, "c", &status());
    }
}

#[test]
fn the_agent_answers_over_a_socket() {
    let agent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tool = UdpSocket::bind("127.0.0.1:0").unwrap();
    tool.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let oid = [&ROOT[..], &[3, 0]].concat();
    tool.send_to(&request(0xA0, "c", &oid), agent.local_addr().unwrap())
        .unwrap();
    assert!(snmp::serve_one(&agent, "c", &status()).unwrap());
    assert!(tool.recv_from(&mut [0; 200]).is_ok());
    tool.send_to(b"junk", agent.local_addr().unwrap()).unwrap();
    assert!(!snmp::serve_one(&agent, "c", &status()).unwrap());
}
