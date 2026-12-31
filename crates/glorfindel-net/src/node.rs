//! The cluster state machine: election, heartbeats, quota and lookups.
//!
//! 2026-12-31, Claude (for alvonellos). Why: the longest-running computer should
//! be the server, but there must never be two, or both would spend the same
//! quota. Idea, borrowed from Raft and leader leases:
//! * one vote per term, stored before it is sent;
//! * a *pre-vote* round, so a rejoining computer cannot disrupt a healthy leader;
//! * a follower that hears a leader (or gives a vote) stays loyal for
//!   `follower_timeout`; the leader acts only for the shorter `leader_lease`,
//!   counted from when it *sent* what the quorum answered. The old lease always
//!   ends before anyone else can be elected.
//!
//! Uptime and speed only decide who *asks first*; votes decide who wins, so a
//! better-ranked but unreachable computer can never block the others.

use crate::{
    config::{ConfigError, NetConfig},
    identity::{Identity, NodeId, verify},
    lookup::{FileKey, HashCache, MAX_PER_KEY, Record, Resolution, Source, Verdict},
    message::{Envelope, MAX_SOCKETS, Message, Status},
    quota::{EntryId, Exhausted, GRANT_TTL_MS, WireEntry},
    roster::Roster,
    store::{Durable, StateStore},
};
use std::collections::{BTreeMap, BTreeSet};

/// Most quota entries in one heartbeat.
const BEAT_ENTRIES: usize = 64;
/// Beat interval while a reservation is waiting, to survive lost packets.
const URGENT_BEAT_MS: u64 = 500;
/// Most lookups waiting for an answer at once.
const MAX_PENDING: usize = 4096;
/// Largest believable step in election terms. Stops a hostile member pushing
/// the counter to its maximum and ending elections for good.
const MAX_TERM_JUMP: u64 = 1 << 20;
/// Wall clock running this far ahead of the monotonic clock means the machine
/// slept or its clock was changed.
const JUMP_MS: u64 = 2_000;

/// The two clocks a node needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// Monotonic milliseconds; only differences matter.
    pub mono_ms: u64,
    /// Wall-clock milliseconds since 1970.
    pub unix_ms: u64,
}

impl Now {
    /// Both clocks at once.
    pub fn new(mono_ms: u64, unix_ms: u64) -> Self {
        Now { mono_ms, unix_ms }
    }
}

/// Things the application should know about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// This computer is now the server.
    BecameLeader {
        /// Election term.
        term: u64,
    },
    /// This computer stopped being the server.
    LostLeadership,
    /// Another computer is the server.
    Following(NodeId),
    /// A reservation is safe to use: make the outside call now.
    QuotaGranted(EntryId),
    /// No quorum confirmed the reservation in time. Do not make the call; the
    /// slot stays counted as spent.
    QuotaExpired(EntryId),
    /// A lookup found something.
    Found {
        /// The file.
        key: FileKey,
        /// What was found.
        resolution: Resolution,
    },
    /// Nobody knows the file: compute the full hash, then [`Node::announce`].
    Unknown(FileKey),
    /// Leader only: a record arrived that may need an outside verdict.
    Judge(Record),
    /// A peer's wall clock differs noticeably from ours.
    ClockDrift {
        /// The peer.
        peer: NodeId,
        /// Its clock minus ours.
        offset_ms: i64,
    },
    /// No other computer has been heard for a long while: carry on scanning
    /// alone. Heartbeats continue, so others can still find this one.
    Alone,
    /// Another computer was heard again after [`Event::Alone`].
    NoLongerAlone,
    /// A computer that knows the invite code asks to be added.
    JoinRequested(crate::roster::Member),
    /// State could not be saved; the node stays silent rather than forget.
    StorageFailed(String),
}

/// What the caller must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Put this on the network.
    Send(Envelope),
    /// Tell the application.
    Emit(Event),
}

/// Why a quota reservation was refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReserveError {
    /// Only the leader may call outside services.
    #[error("not the leader")]
    NotLeader,
    /// Budget spent.
    #[error(transparent)]
    Exhausted(#[from] Exhausted),
    /// State could not be saved, or no randomness.
    #[error("could not record the reservation")]
    Storage,
}

/// Why a node could not start.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// Bad settings.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// This computer's key is not in the roster.
    #[error("this computer is not in the roster")]
    NotMember,
    /// Saved state is unreadable or unwritable.
    #[error("state storage: {0}")]
    Storage(#[from] std::io::Error),
}

enum Role {
    Follower,
    PreCandidate {
        votes: BTreeSet<NodeId>,
    },
    Candidate {
        asked_at: u64,
        votes: BTreeMap<NodeId, Vec<u8>>,
    },
    Leader(Lead),
}

struct Lead {
    /// The signed votes that elected us, sent with every beat.
    proof: Vec<(NodeId, Vec<u8>)>,
    /// Per follower, the send time of the newest thing it answered.
    acked: BTreeMap<NodeId, u64>,
    next_beat: u64,
    /// Quota entry -> computers that have stored it.
    stored: BTreeMap<EntryId, BTreeSet<NodeId>>,
    /// Reservations waiting for a quorum -> last moment they may be granted.
    waiting: BTreeMap<EntryId, u64>,
}

struct Pending {
    key: FileKey,
    deadline: u64,
    /// `true` while only the server has been asked.
    server_only: bool,
    awaiting: BTreeSet<NodeId>,
    /// Calm answers held back in case a later one is alarming.
    held: Vec<Record>,
    /// What our own cache said, used if nobody else knows the file.
    cached: Vec<Record>,
}

struct Peer {
    status: Status,
    heard_at: u64,
}

/// One computer's view of the cluster. Feed it [`Node::tick`] and
/// [`Node::receive`]; carry out the [`Action`]s it returns.
pub struct Node<S: StateStore, C: HashCache> {
    id: NodeId,
    identity: Identity,
    /// Clocks at the last tick, to notice sleep and clock changes.
    last_tick: Now,
    roster: Roster,
    config: NetConfig,
    store: S,
    cache: C,
    state: Durable,
    role: Role,
    leader: Option<NodeId>,
    /// Until then this node will not help elect anyone else.
    loyal_until: u64,
    /// Earliest time of this node's next own campaign, before rank delay.
    campaign_after: u64,
    next_status: u64,
    /// Last time any other member was heard.
    heard_at: u64,
    alone: bool,
    /// Members heard since start, until the member list is activated.
    met: BTreeSet<NodeId>,
    status: Status,
    peers: BTreeMap<NodeId, Peer>,
    pending: BTreeMap<u64, Pending>,
}

impl<S: StateStore, C: HashCache> Node<S, C> {
    /// Loads state and starts as a follower. In a multi-computer cluster it
    /// first listens for `follower_timeout`: it may have just promised loyalty
    /// to a leader before restarting.
    pub fn new(
        identity: Identity,
        roster: Roster,
        config: NetConfig,
        mut store: S,
        cache: C,
        now: Now,
    ) -> Result<Self, NodeError> {
        config.validate()?;
        let id = identity.id();
        roster.get(id).ok_or(NodeError::NotMember)?;
        let mut state = store.load()?;
        // The clock keeps this rising even if the state file is lost, so that
        // peers do not mistake a reinstalled computer for a replay.
        state.boot = state.boot.saturating_add(1).max(now.unix_ms);
        store.save(&state)?;
        let wait = if roster.members().len() == 1 {
            0
        } else {
            config.follower_timeout_ms
        };
        Ok(Node {
            id,
            identity,
            last_tick: now,
            roster,
            config,
            store,
            cache,
            state,
            role: Role::Follower,
            leader: None,
            loyal_until: now.mono_ms + wait,
            campaign_after: now.mono_ms + wait,
            next_status: now.mono_ms,
            heard_at: now.mono_ms,
            alone: false,
            met: BTreeSet::new(),
            status: Status::default(),
            peers: BTreeMap::new(),
            pending: BTreeMap::new(),
        })
    }

    /// This node's ID.
    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Current election term.
    pub fn term(&self) -> u64 {
        self.state.term
    }

    /// Start counter, for [`crate::seal::SignedCipher::new`].
    pub fn boot(&self) -> u64 {
        self.state.boot
    }

    /// The believed leader.
    pub fn leader(&self) -> Option<NodeId> {
        self.leader
    }

    /// The local database.
    pub fn cache(&self) -> &C {
        &self.cache
    }

    /// The last status heard from a peer.
    pub fn peer_status(&self, id: NodeId) -> Option<&Status> {
        self.peers.get(&id).map(|p| &p.status)
    }

    /// Sets the figures broadcast in the next status message.
    pub fn set_status(&mut self, status: Status) {
        self.status = status;
    }

    /// Whether every member has been seen holding this member list. Until then
    /// this computer neither votes nor stands, so that a list changed on some
    /// computers only can never produce a second server beside the old one.
    pub fn is_activated(&self) -> bool {
        self.roster.members().len() == 1 || self.state.activated == Some(self.roster.digest())
    }

    fn activate(&mut self, out: &mut Vec<Action>) {
        if self.state.activated != Some(self.roster.digest()) {
            self.state.activated = Some(self.roster.digest());
            self.save(out);
        }
    }

    /// True only while the lease is valid; check right before outside calls.
    pub fn is_leader(&self, now: Now) -> bool {
        match &self.role {
            Role::Leader(lead) => now.mono_ms < self.lease_end(lead) && self.jumped(now) == 0,
            _ => false,
        }
    }

    /// How far the wall clock has run ahead of the monotonic clock since the
    /// last tick. Linux and macOS monotonic clocks stop during sleep.
    fn jumped(&self, now: Now) -> u64 {
        let wall = now.unix_ms.saturating_sub(self.last_tick.unix_ms);
        let mono = now.mono_ms.saturating_sub(self.last_tick.mono_ms);
        Some(wall.saturating_sub(mono))
            .filter(|j| *j > JUMP_MS)
            .unwrap_or(0)
    }

    /// The lease runs from the newest send time that a quorum has answered.
    fn lease_end(&self, lead: &Lead) -> u64 {
        if self.roster.is_quorum([&self.id]) {
            return u64::MAX;
        }
        let mut times: Vec<u64> = lead.acked.values().copied().collect();
        times.sort_unstable_by(|a, b| b.cmp(a));
        times
            .into_iter()
            .find(|t| {
                let who = lead.acked.iter().filter(|(_, a)| *a >= t).map(|(id, _)| id);
                self.roster.is_quorum(who.chain([&self.id]))
            })
            .map_or(0, |t| t + self.config.leader_lease_ms)
    }

    /// Advances timers.
    pub fn tick(&mut self, now: Now) -> Vec<Action> {
        let mut out = Vec::new();
        if matches!(self.role, Role::Leader(_)) && !self.is_leader(now) {
            self.step_down(&mut out);
            self.campaign_after = now.mono_ms + self.config.follower_timeout_ms;
        }
        // Do not let a jump age quota entries out early.
        let jump = self.jumped(now);
        if jump > 0 {
            self.state.quota.shift(jump);
            self.save(&mut out);
        }
        self.last_tick = now;
        if now.mono_ms >= self.next_status {
            self.next_status = now.mono_ms + self.config.heartbeat_ms;
            // Sent even by a lone computer, so that others can find it.
            {
                let mut status = self.status.clone();
                status.unix_ms = now.unix_ms;
                status.leader = self.is_leader(now);
                status.open_sockets.truncate(MAX_SOCKETS);
                out.push(broadcast(Message::Status(status)));
            }
        }
        if !self.alone && now.mono_ms.saturating_sub(self.heard_at) >= self.config.alone_after_ms {
            self.alone = true;
            out.push(Action::Emit(Event::Alone));
        }
        self.grant(now, &mut out);
        match &self.role {
            Role::Leader(lead) => {
                if now.mono_ms >= lead.next_beat {
                    self.beat(now, &mut out);
                }
            }
            _ => {
                if self.is_activated() && now.mono_ms >= self.campaign_time() {
                    self.pre_campaign(now, &mut out);
                }
            }
        }
        self.expire_lookups(now, &mut out);
        out
    }

    /// Uptime (to the minute), then speed, then ID.
    fn rank_key(&self, id: NodeId, uptime_secs: u64) -> (u64, u32, NodeId) {
        (
            uptime_secs / 60,
            self.roster.get(id).map_or(0, |m| m.speed),
            id,
        )
    }

    /// Better-ranked live computers go first; each earns one stagger of delay.
    fn campaign_time(&self) -> u64 {
        let mine = self.rank_key(self.id, self.status.uptime_secs);
        let ahead = self
            .peers
            .iter()
            .filter(|(_, p)| p.heard_at + self.config.follower_timeout_ms > self.campaign_after)
            .filter(|(id, p)| self.rank_key(**id, p.status.uptime_secs) > mine)
            .count() as u64;
        self.campaign_after + ahead * self.config.stagger_ms
    }

    fn pre_campaign(&mut self, now: Now, out: &mut Vec<Action>) {
        self.leader = None;
        // Retry later, offset by ID so two candidates drift apart.
        let jitter = u64::from(self.id.0[0]) * self.config.stagger_ms / 256;
        self.campaign_after = now.mono_ms + 2 * self.config.stagger_ms + jitter;
        self.role = Role::PreCandidate {
            votes: BTreeSet::from([self.id]),
        };
        out.push(broadcast(Message::PreVote {
            term: self.state.term.saturating_add(1),
        }));
        self.try_campaign(now, out);
    }

    fn try_campaign(&mut self, now: Now, out: &mut Vec<Action>) {
        let Role::PreCandidate { votes } = &self.role else {
            return;
        };
        if !self.roster.is_quorum(votes) {
            return;
        }
        self.state.term = self.state.term.saturating_add(1);
        self.state.voted_for = Some(self.id);
        if !self.save(out) {
            self.role = Role::Follower;
            return;
        }
        let mine = self
            .identity
            .sign(&self.ballot(self.state.term, self.id))
            .to_vec();
        self.role = Role::Candidate {
            asked_at: now.mono_ms,
            votes: BTreeMap::from([(self.id, mine)]),
        };
        out.push(broadcast(Message::RequestVote {
            term: self.state.term,
        }));
        self.try_lead(now, out);
    }

    fn try_lead(&mut self, now: Now, out: &mut Vec<Action>) {
        let Role::Candidate { asked_at, votes } = &self.role else {
            return;
        };
        if !self.roster.is_quorum(votes.keys()) {
            return;
        }
        let proof = votes.iter().map(|(id, s)| (*id, s.clone())).collect();
        let asked_at = *asked_at;
        let acked: BTreeMap<_, _> = votes
            .keys()
            .filter(|v| **v != self.id)
            .map(|v| (*v, asked_at))
            .collect();
        let lead = Lead {
            proof,
            acked,
            next_beat: now.mono_ms,
            stored: BTreeMap::new(),
            waiting: BTreeMap::new(),
        };
        // A very late quorum of votes may already be worthless.
        if now.mono_ms >= self.lease_end(&lead) {
            self.role = Role::Follower;
            return;
        }
        self.role = Role::Leader(lead);
        self.leader = Some(self.id);
        out.push(Action::Emit(Event::BecameLeader {
            term: self.state.term,
        }));
        if self.roster.members().len() > 1 {
            self.beat(now, out);
        }
    }

    fn step_down(&mut self, out: &mut Vec<Action>) {
        if matches!(self.role, Role::Leader(_)) {
            self.leader = None;
            out.push(Action::Emit(Event::LostLeadership));
        }
        self.role = Role::Follower;
    }

    fn save(&mut self, out: &mut Vec<Action>) -> bool {
        match self.store.save(&self.state) {
            Ok(()) => true,
            Err(e) => {
                out.push(Action::Emit(Event::StorageFailed(e.to_string())));
                false
            }
        }
    }

    /// Sends a heartbeat carrying unreplicated quota, uncommitted entries first.
    fn beat(&mut self, now: Now, out: &mut Vec<Action>) {
        let everyone = self.roster.members().len();
        let all = self.state.quota.to_wire(now.unix_ms);
        let Role::Leader(lead) = &mut self.role else {
            return;
        };
        let interval = if lead.waiting.is_empty() {
            self.config.heartbeat_ms
        } else {
            URGENT_BEAT_MS
        };
        lead.next_beat = now.mono_ms + interval;
        let mut quota: Vec<WireEntry> = all
            .into_iter()
            .filter(|w| lead.stored.get(&w.id).map_or(0, BTreeSet::len) + 1 < everyone)
            .collect();
        quota.sort_by_key(|w| !lead.waiting.contains_key(&w.id));
        quota.truncate(BEAT_ENTRIES);
        let (term, proof) = (self.state.term, lead.proof.clone());
        out.push(broadcast(Message::Beat {
            term,
            sent_ms: now.mono_ms,
            quota,
            proof,
        }));
    }

    /// Reserves one outside call. [`Event::QuotaGranted`] follows once a quorum
    /// has stored the reservation (at once on a single computer); make the call
    /// immediately on receiving it.
    pub fn reserve(&mut self, now: Now) -> Result<(EntryId, Vec<Action>), ReserveError> {
        if !self.is_leader(now) {
            return Err(ReserveError::NotLeader);
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| ReserveError::Storage)?;
        self.state.quota.merge(&[], now.unix_ms); // drop expired entries
        self.state
            .quota
            .reserve(id, self.id, now.unix_ms, &self.config.quota)?;
        let mut out = Vec::new();
        if !self.save(&mut out) {
            return Err(ReserveError::Storage);
        }
        if let Role::Leader(lead) = &mut self.role {
            lead.waiting.insert(id, now.mono_ms + GRANT_TTL_MS);
        }
        self.grant(now, &mut out);
        if self.roster.members().len() > 1 {
            self.beat(now, &mut out);
        }
        Ok((id, out))
    }

    /// Releases reservations that a quorum now holds and expires stale ones.
    fn grant(&mut self, now: Now, out: &mut Vec<Action>) {
        let leading = self.is_leader(now);
        let Role::Leader(lead) = &mut self.role else {
            return;
        };
        let (roster, me, stored) = (&self.roster, self.id, &lead.stored);
        lead.waiting.retain(|id, deadline| {
            if now.mono_ms > *deadline {
                out.push(Action::Emit(Event::QuotaExpired(*id)));
                return false;
            }
            let holders = stored.get(id).into_iter().flatten().chain([&me]);
            if leading && roster.is_quorum(holders) {
                out.push(Action::Emit(Event::QuotaGranted(*id)));
                return false;
            }
            true
        });
    }

    /// Handles one authenticated message from a roster member.
    pub fn receive(&mut self, now: Now, from: NodeId, message: Message) -> Vec<Action> {
        let mut out = Vec::new();
        if from == self.id || self.roster.get(from).is_none() {
            return out;
        }
        let claimed = match &message {
            Message::PreVote { term }
            | Message::PreVoteGranted { term }
            | Message::RequestVote { term }
            | Message::Vote { term, .. }
            | Message::Beat { term, .. }
            | Message::BeatAck { term, .. } => *term,
            _ => 0,
        };
        if claimed > self.state.term.saturating_add(MAX_TERM_JUMP) {
            return out;
        }
        self.heard_at = now.mono_ms;
        // The sealer only passes on packets made with the same member list.
        if !self.is_activated() {
            self.met.insert(from);
            if self.met.len() + 1 == self.roster.members().len() {
                self.activate(&mut out);
            }
        }
        if std::mem::take(&mut self.alone) {
            out.push(Action::Emit(Event::NoLongerAlone));
        }
        let leading = self.is_leader(now);
        let loyal = leading || now.mono_ms < self.loyal_until;
        match message {
            Message::Status(status) => {
                let offset = status.unix_ms as i64 - now.unix_ms as i64;
                if offset.unsigned_abs() > self.config.drift_warn_ms {
                    out.push(Action::Emit(Event::ClockDrift {
                        peer: from,
                        offset_ms: offset,
                    }));
                }
                self.peers.insert(
                    from,
                    Peer {
                        status,
                        heard_at: now.mono_ms,
                    },
                );
            }
            Message::PreVote { term } => {
                if !loyal && self.is_activated() && term > self.state.term {
                    out.push(send(from, Message::PreVoteGranted { term }));
                }
            }
            Message::PreVoteGranted { term } => {
                if term == self.state.term.saturating_add(1)
                    && let Role::PreCandidate { votes } = &mut self.role
                {
                    votes.insert(from);
                    self.try_campaign(now, &mut out);
                }
            }
            Message::RequestVote { term } => self.on_request_vote(now, from, term, loyal, &mut out),
            Message::Vote {
                term,
                granted,
                quota,
                signature,
            } => {
                if term > self.state.term {
                    self.adopt(term, &mut out);
                } else if term == self.state.term && granted {
                    let valid = self.signed_by(from, term, self.id, &signature);
                    if let (true, Role::Candidate { votes, .. }) = (valid, &mut self.role) {
                        votes.insert(from, signature);
                        self.state.quota.merge(&quota, now.unix_ms);
                        if self.save(&mut out) {
                            self.try_lead(now, &mut out);
                        }
                    }
                }
            }
            Message::Beat {
                term,
                sent_ms,
                quota,
                proof,
            } => {
                // Verified once per leader and term, then remembered.
                let known = term == self.state.term && self.leader == Some(from);
                if term < self.state.term || known || self.proves(term, from, &proof) {
                    self.on_beat(now, from, term, sent_ms, &quota, &mut out)
                }
            }
            Message::BeatAck {
                term,
                sent_ms,
                stored,
            } => {
                if term > self.state.term {
                    self.adopt(term, &mut out);
                } else if term == self.state.term
                    && let Role::Leader(lead) = &mut self.role
                {
                    // A follower cannot have answered a beat not yet sent.
                    if sent_ms <= now.mono_ms {
                        let t = lead.acked.entry(from).or_insert(sent_ms);
                        *t = (*t).max(sent_ms);
                    }
                    for e in stored.into_iter().filter(|e| self.state.quota.contains(e)) {
                        lead.stored.entry(e).or_default().insert(from);
                    }
                    self.grant(now, &mut out);
                }
            }
            Message::Query { request, key } => {
                let mut records = self.cache.get(&key);
                records.truncate(MAX_PER_KEY);
                out.push(send(from, Message::Answer { request, records }));
            }
            Message::Answer { request, records } => {
                self.on_answer(now, from, request, records, &mut out)
            }
            Message::Announce { record } => self.on_announce(from, record, &mut out),
        }
        out
    }

    /// What a voter signs: this cluster, this term, this candidate.
    fn ballot(&self, term: u64, candidate: NodeId) -> Vec<u8> {
        [
            &b"glorfindel-net v1 ballot"[..],
            &self.roster.digest(),
            &term.to_le_bytes(),
            &candidate.0,
        ]
        .concat()
    }

    fn signed_by(&self, voter: NodeId, term: u64, candidate: NodeId, sig: &[u8]) -> bool {
        <&[u8; 64]>::try_from(sig).is_ok_and(|s| verify(voter, &self.ballot(term, candidate), s))
    }

    /// True if a majority really voted for `leader` in `term`, so that one
    /// hostile member cannot simply declare itself the server.
    fn proves(&self, term: u64, leader: NodeId, proof: &[(NodeId, Vec<u8>)]) -> bool {
        proof.len() <= self.roster.members().len()
            && self.roster.is_quorum(
                proof
                    .iter()
                    .filter(|(v, s)| self.signed_by(*v, term, leader, s))
                    .map(|(v, _)| v),
            )
    }

    /// Moves to a newer term, giving up any role.
    fn adopt(&mut self, term: u64, out: &mut Vec<Action>) {
        self.state.term = term;
        self.state.voted_for = None;
        self.step_down(out);
        self.save(out);
    }

    fn on_request_vote(
        &mut self,
        now: Now,
        from: NodeId,
        term: u64,
        loyal: bool,
        out: &mut Vec<Action>,
    ) {
        if !self.is_activated() {
            return;
        }
        // While loyal, do not even adopt the term: that would disturb the leader.
        if loyal && !(term == self.state.term && self.state.voted_for == Some(from)) {
            return;
        }
        if term > self.state.term {
            self.adopt(term, out);
        }
        let granted = term == self.state.term && self.state.voted_for.is_none_or(|v| v == from);
        if granted {
            self.state.voted_for = Some(from);
            if !self.save(out) {
                return;
            }
            self.role = Role::Follower;
            self.loyal_until = now.mono_ms + self.config.follower_timeout_ms;
            self.campaign_after = self.loyal_until;
        }
        let quota = if granted {
            self.state.quota.to_wire(now.unix_ms)
        } else {
            Vec::new()
        };
        let signature = if granted {
            self.identity
                .sign(&self.ballot(self.state.term, from))
                .to_vec()
        } else {
            Vec::new()
        };
        let term = self.state.term;
        out.push(send(
            from,
            Message::Vote {
                term,
                granted,
                quota,
                signature,
            },
        ));
    }

    fn on_beat(
        &mut self,
        now: Now,
        from: NodeId,
        term: u64,
        sent_ms: u64,
        quota: &[WireEntry],
        out: &mut Vec<Action>,
    ) {
        if term < self.state.term {
            let reply = Message::BeatAck {
                term: self.state.term,
                sent_ms,
                stored: Vec::new(),
            };
            out.push(send(from, reply));
            return;
        }
        if term > self.state.term {
            self.adopt(term, out);
        }
        self.step_down(out);
        // A proven leader was elected only after everyone held this list.
        self.activate(out);
        let changed = self.leader != Some(from);
        self.leader = Some(from);
        self.state.voted_for = Some(from);
        self.loyal_until = now.mono_ms + self.config.follower_timeout_ms;
        self.campaign_after = self.loyal_until;
        self.state.quota.merge(quota, now.unix_ms);
        if !self.save(out) {
            return;
        }
        if changed {
            out.push(Action::Emit(Event::Following(from)));
        }
        let stored = quota.iter().map(|w| w.id).collect();
        out.push(send(
            from,
            Message::BeatAck {
                term,
                sent_ms,
                stored,
            },
        ));
    }

    /// Starts a lookup: own cache, then the server, then everyone else. A
    /// cached record that is not alarming is checked with the others again,
    /// because someone may since have learned something worse.
    pub fn lookup(&mut self, now: Now, key: FileKey) -> Vec<Action> {
        let cached = self.cache.get(&key);
        let local = |records| {
            let resolution = Resolution {
                records,
                source: Source::Local,
            };
            vec![Action::Emit(Event::Found { key, resolution })]
        };
        let alarming = cached.iter().any(|r| r.verdict >= Verdict::Suspicious);
        let alone = self.roster.members().len() == 1;
        if !cached.is_empty() && (alarming || alone || self.is_leader(now)) {
            return local(cached);
        }
        let mut bytes = [0; 8];
        if alone || self.pending.len() >= MAX_PENDING || getrandom::fill(&mut bytes).is_err() {
            return if cached.is_empty() {
                vec![Action::Emit(Event::Unknown(key))]
            } else {
                local(cached)
            };
        }
        let request = u64::from_le_bytes(bytes);
        let mut p = Pending {
            key,
            deadline: 0,
            server_only: true,
            awaiting: BTreeSet::new(),
            held: Vec::new(),
            cached,
        };
        let mut out = Vec::new();
        match self.leader.filter(|l| *l != self.id) {
            Some(server) => {
                p.awaiting.insert(server);
                p.deadline = now.mono_ms + self.config.query_timeout_ms;
                out.push(send(server, Message::Query { request, key }));
            }
            None => self.ask_peers(now, request, &mut p, &mut out),
        }
        self.pending.insert(request, p);
        out
    }

    /// Second stage of a lookup.
    fn ask_peers(&self, now: Now, request: u64, p: &mut Pending, out: &mut Vec<Action>) {
        p.server_only = false;
        p.deadline = now.mono_ms + self.config.query_timeout_ms;
        p.awaiting = self
            .roster
            .members()
            .iter()
            .map(|m| m.id)
            .filter(|id| *id != self.id)
            .collect();
        out.push(broadcast(Message::Query {
            request,
            key: p.key,
        }));
    }

    fn on_answer(
        &mut self,
        now: Now,
        from: NodeId,
        request: u64,
        records: Vec<Record>,
        out: &mut Vec<Action>,
    ) {
        let Some(p) = self.pending.get_mut(&request) else {
            return;
        };
        if !p.awaiting.remove(&from) {
            return;
        }
        let key = p.key;
        let from_leader = self.leader == Some(from);
        let records: Vec<Record> = records
            .into_iter()
            .take(MAX_PER_KEY)
            .filter(|r| r.key == key)
            .map(|r| r.vetted(from_leader))
            .collect();
        // Settle at once only for the leader's word or bad news; otherwise a
        // quick calm answer could hide a slower alarming one.
        let settled = !records.is_empty()
            && (from_leader || records.iter().any(|r| r.verdict >= Verdict::Suspicious));
        for r in records {
            if settled || !p.held.contains(&r) {
                p.held.insert(if settled { 0 } else { p.held.len() }, r);
            }
        }
        if settled || (p.awaiting.is_empty() && !p.held.is_empty()) {
            let Some(p) = self.pending.remove(&request) else {
                return;
            };
            let source = if from_leader {
                Source::Server
            } else {
                Source::Peer
            };
            self.found(key, p.held, source, from_leader, out);
        } else if p.awaiting.is_empty() {
            p.deadline = now.mono_ms;
            self.expire_lookups(now, out);
        }
    }

    fn found(
        &mut self,
        key: FileKey,
        mut records: Vec<Record>,
        source: Source,
        authoritative: bool,
        out: &mut Vec<Action>,
    ) {
        records.truncate(MAX_PER_KEY);
        for r in &records {
            self.remember(r.clone(), authoritative);
        }
        let resolution = Resolution { records, source };
        out.push(Action::Emit(Event::Found { key, resolution }));
    }

    fn expire_lookups(&mut self, now: Now, out: &mut Vec<Action>) {
        let due: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| now.mono_ms >= p.deadline)
            .map(|(r, _)| *r)
            .collect();
        for request in due {
            let Some(mut p) = self.pending.remove(&request) else {
                continue;
            };
            if !p.held.is_empty() {
                self.found(p.key, p.held, Source::Peer, false, out);
            } else if p.server_only {
                self.ask_peers(now, request, &mut p, out);
                self.pending.insert(request, p);
            } else if !p.cached.is_empty() {
                let resolution = Resolution {
                    records: p.cached,
                    source: Source::Local,
                };
                let key = p.key;
                out.push(Action::Emit(Event::Found { key, resolution }));
            } else {
                out.push(Action::Emit(Event::Unknown(p.key)));
            }
        }
    }

    /// Only the leader may lower an alarm; others can only raise one.
    fn remember(&mut self, record: Record, authoritative: bool) {
        let known = self
            .cache
            .get(&record.key)
            .into_iter()
            .find(|r| r.sha256 == record.sha256);
        match known {
            // "Unknown" is not a judgement, so it never replaces one.
            Some(_) if record.verdict == Verdict::Unknown => {}
            Some(old) if !authoritative && old.verdict >= record.verdict => {}
            _ => self.cache.put(record),
        }
    }

    /// Records a file this computer hashed or judged and tells the others. A
    /// follower cannot declare a file clean.
    pub fn announce(&mut self, now: Now, record: Record) -> Vec<Action> {
        let leading = self.is_leader(now);
        let record = record.vetted(leading);
        self.remember(record.clone(), leading);
        let mut out = Vec::new();
        if self.roster.members().len() > 1 {
            out.push(broadcast(Message::Announce {
                record: record.clone(),
            }));
        }
        if leading && record.verdict == Verdict::Unknown {
            out.push(Action::Emit(Event::Judge(record)));
        }
        out
    }

    fn on_announce(&mut self, from: NodeId, record: Record, out: &mut Vec<Action>) {
        let authoritative = self.leader == Some(from);
        let record = record.vetted(authoritative);
        let me_leading = matches!(self.role, Role::Leader(_));
        let keep = me_leading
            || crate::shard::owners(&self.roster, &record.key, self.config.replicas)
                .contains(&self.id)
            || !self.cache.get(&record.key).is_empty();
        if keep {
            self.remember(record.clone(), authoritative);
        }
        if me_leading && record.verdict == Verdict::Unknown {
            out.push(Action::Emit(Event::Judge(record)));
        }
    }
}

fn send(to: NodeId, message: Message) -> Action {
    Action::Send(Envelope { to, message })
}

fn broadcast(message: Message) -> Action {
    send(NodeId::BROADCAST, message)
}
