//! A simulated LAN with virtual clocks.
//!
//! 2026-12-31, Claude (for alvonellos). Why: splits, crashes, lost and late
//! packets cannot be produced on demand on real hardware. Idea: run the real
//! state machine, deliver its messages ourselves, and check after every step
//! that there is never more than one leader. All randomness comes from a seed,
//! so a failure replays exactly.
#![allow(dead_code)]

use glorfindel_net::prelude::*;
use std::collections::BTreeMap;

pub const STEP: u64 = 250;

/// xorshift64*, enough for test scheduling.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n.max(1)
    }
}

pub type SimNode = Node<MemStore, MemCache>;

struct Packet {
    due: u64,
    from: usize,
    to: usize,
    message: Message,
}

pub struct Sim {
    pub now: u64,
    pub ids: Vec<NodeId>,
    pub roster: Roster,
    pub config: NetConfig,
    pub nodes: Vec<Option<SimNode>>,
    pub stores: Vec<MemStore>,
    pub events: Vec<Vec<Event>>,
    /// Simulated time of every granted outside call.
    pub grants: Vec<u64>,
    /// Group number per node; packets cross only within a group.
    pub group: Vec<u8>,
    pub drop_percent: u64,
    pub max_delay: u64,
    /// Wall-clock error per node.
    pub skew: Vec<i64>,
    queue: Vec<Packet>,
    pub rng: Rng,
}

pub fn ident(n: usize) -> Identity {
    Identity::from_seed([n as u8 + 1; 32])
}

pub fn id(n: usize) -> NodeId {
    ident(n).id()
}

impl Sim {
    /// `n` computers; node 0 has been up longest, then 1, and so on.
    pub fn new(n: usize, seed: u64) -> Sim {
        Self::with_config(n, seed, NetConfig::default())
    }

    pub fn with_config(n: usize, seed: u64, config: NetConfig) -> Sim {
        let ids: Vec<_> = (0..n).map(id).collect();
        let members = (0..n)
            .map(|i| Member::new(id(i), "pc", 100 - i as u32))
            .collect();
        let mut sim = Sim {
            now: 0,
            roster: Roster::new(members, None).unwrap(),
            ids,
            config,
            nodes: (0..n).map(|_| None).collect(),
            stores: (0..n).map(|_| MemStore::default()).collect(),
            events: vec![Vec::new(); n],
            grants: Vec::new(),
            group: vec![0; n],
            drop_percent: 0,
            max_delay: 0,
            skew: vec![0; n],
            queue: Vec::new(),
            rng: Rng::new(seed),
        };
        // An established cluster: every member has already seen every other.
        for i in 0..n {
            let activated = Some(sim.roster.digest());
            let state = Durable {
                activated,
                ..Durable::default()
            };
            sim.stores[i].save(&state).unwrap();
            sim.start(i);
        }
        sim
    }

    /// Each node's monotonic clock has its own origin, as on real machines.
    pub fn clock(&self, i: usize) -> Now {
        let unix = 1_800_000_000_000i64 + self.now as i64 + self.skew[i];
        Now::new(self.now + i as u64 * 1_000_003, unix as u64)
    }

    pub fn start(&mut self, i: usize) {
        let mut node = Node::new(
            ident(i),
            self.roster.clone(),
            self.config,
            self.stores[i].clone(),
            MemCache::default(),
            self.clock(i),
        )
        .unwrap();
        node.set_status(Status {
            uptime_secs: 100_000 - i as u64 * 1_000,
            ..Status::default()
        });
        self.nodes[i] = Some(node);
    }

    pub fn crash(&mut self, i: usize) {
        self.nodes[i] = None;
    }

    pub fn leaders(&self) -> Vec<usize> {
        (0..self.nodes.len())
            .filter(|&i| {
                self.nodes[i]
                    .as_ref()
                    .is_some_and(|n| n.is_leader(self.clock(i)))
            })
            .collect()
    }

    pub fn leader(&self) -> Option<usize> {
        self.leaders().first().copied()
    }

    pub fn node(&mut self, i: usize) -> &mut SimNode {
        self.nodes[i].as_mut().expect("node is running")
    }

    pub fn perform(&mut self, from: usize, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Emit(e) => {
                    if matches!(e, Event::QuotaGranted(_)) {
                        self.grants.push(self.now);
                    }
                    self.events[from].push(e);
                }
                Action::Send(env) => {
                    for to in 0..self.ids.len() {
                        let wanted = env.to == NodeId::BROADCAST || env.to == self.ids[to];
                        if to == from || !wanted || self.rng.below(100) < self.drop_percent {
                            continue;
                        }
                        let due = self.now + self.rng.below(self.max_delay + 1);
                        let message = env.message.clone();
                        self.queue.push(Packet {
                            due,
                            from,
                            to,
                            message,
                        });
                    }
                }
            }
        }
    }

    /// Delivers everything due now, including replies that are due at once.
    fn deliver(&mut self) {
        loop {
            let now = self.now;
            let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.queue)
                .into_iter()
                .partition(|p| p.due <= now);
            self.queue = later;
            if due.is_empty() {
                return;
            }
            for p in due {
                if self.group[p.from] != self.group[p.to] {
                    continue;
                }
                let clock = self.clock(p.to);
                let from = self.ids[p.from];
                if let Some(node) = self.nodes[p.to].as_mut() {
                    let actions = node.receive(clock, from, p.message);
                    self.perform(p.to, actions);
                    self.check();
                }
            }
        }
    }

    pub fn check(&self) {
        let leaders = self.leaders();
        assert!(
            leaders.len() <= 1,
            "two leaders {leaders:?} at {} ms",
            self.now
        );
    }

    pub fn step(&mut self) {
        self.now += STEP;
        self.deliver();
        for i in 0..self.nodes.len() {
            let clock = self.clock(i);
            if let Some(node) = self.nodes[i].as_mut() {
                let actions = node.tick(clock);
                self.perform(i, actions);
            }
        }
        self.deliver();
        self.check();
    }

    pub fn run_secs(&mut self, secs: u64) {
        for _ in 0..secs * 1000 / STEP {
            self.step();
        }
    }

    /// Asks the current leader for one call; errors are fine.
    pub fn try_reserve(&mut self) {
        if let Some(i) = self.leader() {
            let clock = self.clock(i);
            if let Ok((_, actions)) = self.node(i).reserve(clock) {
                self.perform(i, actions);
                self.deliver();
            }
        }
    }

    pub fn lookup(&mut self, i: usize, key: FileKey) {
        let clock = self.clock(i);
        let actions = self.node(i).lookup(clock, key);
        self.perform(i, actions);
    }

    pub fn announce(&mut self, i: usize, record: Record) {
        let clock = self.clock(i);
        let actions = self.node(i).announce(clock, record);
        self.perform(i, actions);
        self.deliver();
    }

    pub fn event_counts(&self) -> BTreeMap<usize, usize> {
        self.events.iter().map(Vec::len).enumerate().collect()
    }
}

pub fn key(n: u8) -> FileKey {
    FileKey {
        size: u64::from(n) + 100,
        fast: [n; 32],
    }
}

pub fn record(n: u8, verdict: Verdict) -> Record {
    Record {
        key: key(n),
        sha256: [n ^ 0xFF; 32],
        verdict,
    }
}
