//! The shared outside-call budget. 2026-12-31, Claude (for alvonellos).

mod support;
use glorfindel_net::{
    node::ReserveError,
    prelude::*,
    quota::{QuotaLog, WireEntry},
};
use support::*;

const DAY: u64 = 86_400_000;
const ME: NodeId = NodeId([1; 32]);

fn limits(per_minute: u32, per_day: u32, min_spacing_ms: u64) -> QuotaLimits {
    QuotaLimits {
        per_minute,
        per_day,
        min_spacing_ms,
    }
}

fn wire(n: u8, age_ms: u64) -> WireEntry {
    WireEntry {
        id: [n; 16],
        age_ms,
        by: ME,
    }
}

/// 2026-12-31, Claude: a call may start up to two seconds after it was reserved,
/// so the gap between reservations has to be that much wider.
#[test]
fn a_late_start_still_keeps_the_calls_apart() {
    let l = limits(100, 100, 5_000);
    let mut log = QuotaLog::default();
    log.reserve([1; 16], ME, 1_000, &l).unwrap();
    assert_eq!(
        log.wait_ms(1_000, &l),
        5_000 + glorfindel_net::quota::GRANT_TTL_MS
    );
    assert_eq!(
        log.wait_ms(1_000 + 5_000 + glorfindel_net::quota::GRANT_TTL_MS, &l),
        0
    );
}

#[test]
fn free_tier_allows_four_spaced_calls_a_minute() {
    let l = QuotaLimits::default();
    let mut log = QuotaLog::default();
    let mut granted = Vec::new();
    for t in (0..60_000).step_by(500) {
        if log
            .reserve([granted.len() as u8; 16], ME, 1_000_000 + t, &l)
            .is_ok()
        {
            granted.push(t);
        }
    }
    assert_eq!(granted, [0, 17_500, 35_000, 52_500]);
}

#[test]
fn daily_limit_reports_the_real_wait() {
    let l = limits(100, 2, 0);
    let mut log = QuotaLog::default();
    log.reserve([1; 16], ME, 5_000, &l).unwrap();
    log.reserve([2; 16], ME, 6_000, &l).unwrap();
    let e = log.reserve([3; 16], ME, 7_000, &l).unwrap_err();
    assert_eq!(e.retry_after_ms, 5_000 + DAY + 2_000 - 7_000);
    assert!(e.to_string().contains("retry in"));
    assert!(
        log.reserve([3; 16], ME, 7_000 + e.retry_after_ms, &l)
            .is_ok()
    );
}

#[test]
fn a_zero_per_minute_limit_does_not_panic() {
    assert_eq!(QuotaLog::default().wait_ms(5, &limits(0, 0, 0)), 0);
}

#[test]
fn merging_is_order_independent_and_idempotent() {
    let a = [wire(1, 10), wire(2, 20)];
    let b = [wire(2, 5), wire(3, 1)];
    let (mut x, mut y) = (QuotaLog::default(), QuotaLog::default());
    for set in [&a, &b, &a] {
        x.merge(set, 1_000);
    }
    for set in [&b, &a] {
        y.merge(set, 1_000);
    }
    assert_eq!(x, y);
    assert_eq!(x.len(), 3);
}

#[test]
fn old_entries_are_forgotten_and_never_resent() {
    let mut log = QuotaLog::default();
    log.merge(&[wire(1, 0)], 1_000);
    log.merge(&[wire(2, 2 * DAY)], 1_000);
    assert_eq!(log.len(), 1);
    assert!(log.to_wire(1_000 + 2 * DAY).is_empty());
    log.merge(&[], 1_000 + 2 * DAY);
    assert!(log.is_empty());
}

#[test]
fn ages_survive_a_computer_with_a_wrong_clock() {
    let mut fast_clock = QuotaLog::default();
    fast_clock.merge(&[wire(1, 30_000)], 9_000_000_000);
    let sent = fast_clock.to_wire(9_000_000_000);
    let mut slow_clock = QuotaLog::default();
    slow_clock.merge(&sent, 1_000_000);
    assert_eq!(slow_clock.wait_ms(1_000_000, &limits(1, 9, 0)), 32_000);
}

#[test]
fn only_the_leader_may_reserve() {
    let mut sim = Sim::new(3, 1);
    sim.run_secs(120);
    let clock = sim.clock(1);
    assert_eq!(
        sim.node(1).reserve(clock).unwrap_err(),
        ReserveError::NotLeader
    );
}

#[test]
fn a_grant_waits_for_a_quorum() {
    let mut sim = Sim::new(3, 2);
    sim.run_secs(120);
    sim.group = vec![0, 1, 1];
    sim.try_reserve();
    sim.run_secs(5);
    assert!(sim.grants.is_empty(), "nobody else has stored it");
    sim.group = vec![0; 3];
    sim.try_reserve();
    assert!(sim.grants.is_empty(), "the unconfirmed slot still counts");
    sim.run_secs(16);
    sim.try_reserve();
    assert_eq!(sim.grants.len(), 1);
}

/// Regression: a reservation confirmed late must not be used late, or calls
/// bunch up (found by the chaos test, seed 8: five calls in one minute).
#[test]
fn a_late_confirmation_expires_instead_of_granting() {
    let mut sim = Sim::new(3, 7);
    sim.run_secs(120);
    sim.group = vec![0, 1, 1];
    sim.try_reserve();
    sim.run_secs(5);
    sim.group = vec![0; 3];
    sim.run_secs(30);
    assert!(sim.grants.is_empty());
    assert!(
        sim.events[0]
            .iter()
            .any(|e| matches!(e, Event::QuotaExpired(_)))
    );
}

#[test]
fn a_single_computer_is_granted_at_once_and_runs_out() {
    let mut sim = Sim::new(1, 3);
    sim.step();
    sim.try_reserve();
    sim.try_reserve();
    assert_eq!(sim.grants.len(), 1);
    let clock = sim.clock(0);
    assert!(matches!(
        sim.node(0).reserve(clock),
        Err(ReserveError::Exhausted(_))
    ));
}

#[test]
fn a_new_leader_knows_what_the_old_one_spent() {
    let config = NetConfig {
        quota: limits(1000, 3, 0),
        ..NetConfig::default()
    };
    let mut sim = Sim::with_config(5, 4, config);
    sim.run_secs(120);
    for _ in 0..3 {
        sim.try_reserve();
        sim.run_secs(1);
    }
    assert_eq!(sim.grants.len(), 3);
    sim.crash(0);
    sim.run_secs(180);
    let i = sim.leader().unwrap();
    assert_ne!(i, 0);
    let clock = sim.clock(i);
    assert!(matches!(
        sim.node(i).reserve(clock),
        Err(ReserveError::Exhausted(_))
    ));
}

#[test]
fn spent_quota_survives_a_restart() {
    let mut sim = Sim::new(1, 5);
    sim.step();
    sim.try_reserve();
    sim.crash(0);
    sim.start(0);
    sim.step();
    sim.try_reserve();
    assert_eq!(sim.grants.len(), 1);
}

#[test]
fn an_unsaveable_reservation_is_refused() {
    let mut sim = Sim::new(1, 6);
    sim.step();
    sim.stores[0]
        .broken
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let clock = sim.clock(0);
    assert_eq!(
        sim.node(0).reserve(clock).unwrap_err(),
        ReserveError::Storage
    );
}

/// Worst case: a full day's log must still fit into one vote packet.
#[test]
fn a_full_quota_log_fits_in_one_datagram() {
    let entries: Vec<_> = (0..1100u32)
        .map(|n| {
            let mut id = [0xFF; 16];
            id[..4].copy_from_slice(&n.to_le_bytes());
            WireEntry {
                id,
                age_ms: DAY,
                by: NodeId([0xFF; 32]),
            }
        })
        .collect();
    let bytes = postcard::to_stdvec(&Message::Vote {
        term: u64::MAX,
        granted: true,
        quota: entries,
        signature: vec![0; 64],
    })
    .unwrap();
    assert!(bytes.len() < 60_000, "{}", bytes.len());
}

#[test]
fn a_flood_of_entries_is_capped_without_freeing_budget() {
    use glorfindel_net::quota::MAX_ENTRIES;
    let flood: Vec<_> = (0..3000u32)
        .map(|n| {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&n.to_le_bytes());
            WireEntry {
                id,
                age_ms: u64::from(n),
                by: ME,
            }
        })
        .collect();
    let mut log = QuotaLog::default();
    log.merge(&flood, 10_000_000);
    assert_eq!(log.len(), MAX_ENTRIES);
    assert!(log.wait_ms(10_000_000, &limits(5000, 1000, 0)) > 0);
}

#[test]
fn moving_the_wall_clock_forward_does_not_refill_the_budget() {
    let mut sim = Sim::new(1, 9);
    sim.step();
    sim.try_reserve();
    sim.skew[0] = 2 * DAY as i64;
    sim.run_secs(1);
    sim.try_reserve();
    assert_eq!(sim.grants.len(), 1);
}
