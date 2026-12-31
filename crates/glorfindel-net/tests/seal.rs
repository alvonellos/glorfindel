//! What an attacker on the LAN can and cannot do. 2026-12-31, Claude.

use glorfindel_net::{
    identity::Identity,
    message::Envelope,
    prelude::*,
    seal::{MAX_PACKET, SealError, Sealer, SignedCipher},
};

fn ident(n: u8) -> Identity {
    Identity::from_seed([n; 32])
}

fn roster(ns: &[u8]) -> Roster {
    Roster::new(
        ns.iter()
            .map(|&n| Member::new(ident(n).id(), "pc", u32::from(n)))
            .collect(),
        None,
    )
    .unwrap()
}

fn cipher(n: u8, boot: u64) -> SignedCipher {
    SignedCipher::new(ident(n), [7; 32], roster(&[1, 2, 3]), boot)
}

fn to(to: NodeId) -> Envelope {
    Envelope {
        to,
        message: Message::PreVote { term: 5 },
    }
}

fn all() -> Envelope {
    to(NodeId::BROADCAST)
}

#[test]
fn a_genuine_packet_opens_once() {
    let (mut a, mut b) = (cipher(1, 1), cipher(2, 1));
    let p = a.seal(&all()).unwrap();
    let (from, env) = b.open(&p).unwrap();
    assert_eq!(from, ident(1).id());
    assert_eq!(env, all());
    assert_eq!(b.open(&p), Err(SealError::Replay));
}

#[test]
fn the_content_is_not_readable_on_the_wire() {
    let mut a = cipher(1, 1);
    let env = Envelope {
        to: NodeId::BROADCAST,
        message: Message::Announce {
            record: Record {
                key: FileKey {
                    size: 1,
                    fast: [0xAB; 32],
                },
                sha256: [0xCD; 32],
                verdict: Verdict::Unknown,
            },
        },
    };
    let p = a.seal(&env).unwrap();
    assert!(
        !p.windows(8)
            .any(|w| w == [0xCD; 8] || *w == ident(1).id().0[..8])
    );
    assert_ne!(p, a.seal(&env).unwrap(), "fresh nonce every time");
}

#[test]
fn any_flipped_bit_is_rejected() {
    let (mut a, mut b) = (cipher(1, 1), cipher(2, 1));
    let p = a.seal(&all()).unwrap();
    for i in 0..p.len() {
        let mut bad = p.clone();
        bad[i] ^= 1;
        assert!(b.open(&bad).is_err(), "byte {i}");
    }
    assert!(
        b.open(&p).is_ok(),
        "rejects did not disturb the replay window"
    );
}

#[test]
fn junk_and_truncation_are_rejected() {
    let mut b = cipher(2, 1);
    for junk in [&b""[..], b"GLF1", b"GLF1short", &[0; 100], &[b'G'; 2000]] {
        assert_eq!(b.open(junk), Err(SealError::Unreadable));
    }
}

#[test]
fn another_cluster_key_cannot_speak() {
    let mut a = SignedCipher::new(ident(1), [8; 32], roster(&[1, 2, 3]), 1);
    assert_eq!(
        cipher(2, 1).open(&a.seal(&all()).unwrap()),
        Err(SealError::Unreadable)
    );
}

#[test]
fn a_stranger_who_learned_the_cluster_key_is_still_refused() {
    let mut mallory = SignedCipher::new(ident(9), [7; 32], roster(&[1, 2, 9]), 1);
    assert_eq!(
        cipher(2, 1).open(&mallory.seal(&all()).unwrap()),
        Err(SealError::Forged)
    );
}

#[test]
fn a_different_member_list_is_noticed() {
    let mut a = SignedCipher::new(ident(1), [7; 32], roster(&[1, 2]), 1);
    assert_eq!(
        cipher(2, 1).open(&a.seal(&all()).unwrap()),
        Err(SealError::RosterMismatch)
    );
}

#[test]
fn a_packet_for_one_computer_cannot_be_replayed_to_another() {
    let p = cipher(1, 1).seal(&to(ident(2).id())).unwrap();
    assert_eq!(cipher(3, 1).open(&p), Err(SealError::NotForUs));
    assert!(cipher(2, 1).open(&p).is_ok());
}

#[test]
fn an_echo_of_our_own_broadcast_is_refused() {
    let mut a = cipher(1, 1);
    let p = a.seal(&all()).unwrap();
    assert_eq!(a.open(&p), Err(SealError::Forged));
}

#[test]
fn packets_from_before_a_restart_are_refused() {
    let mut b = cipher(2, 1);
    let old = cipher(1, 1).seal(&all()).unwrap();
    b.open(&cipher(1, 2).seal(&all()).unwrap()).unwrap();
    assert_eq!(b.open(&old), Err(SealError::Replay));
}

#[test]
fn oversized_messages_are_reported() {
    let env = Envelope {
        to: NodeId::BROADCAST,
        message: Message::BeatAck {
            term: 1,
            sent_ms: 1,
            stored: vec![[0; 16]; MAX_PACKET / 8],
        },
    };
    assert_eq!(cipher(1, 1).seal(&env), Err(SealError::TooLarge));
}
