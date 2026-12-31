//! The messages computers exchange.
//!
//! 2026-12-31, Claude (for alvonellos). Why: one closed, typed list is easier
//! to audit than free-form JSON. Encoded with postcard (compact, no schema
//! guessing) and always sealed by [`crate::seal`] before touching the network.

use crate::{
    identity::NodeId,
    lookup::{FileKey, Record},
    quota::{EntryId, WireEntry},
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Self-reported health and progress, broadcast by every computer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Seconds since boot; the longest-running computer is preferred as leader.
    pub uptime_secs: u64,
    /// Sender's wall clock, used only to warn about drift.
    pub unix_ms: u64,
    /// Whether the sender leads.
    pub leader: bool,
    /// Processor load, percent.
    pub cpu_percent: u8,
    /// Free memory, MiB.
    pub mem_free_mb: u64,
    /// Files waiting to be processed.
    pub queue_depth: u32,
    /// Files hashed.
    pub files_scanned: u64,
    /// Files judged malicious.
    pub files_caught: u64,
    /// Lookups in flight.
    pub files_transmitting: u64,
    /// Answers received.
    pub files_received: u64,
    /// Failures.
    pub files_failed: u64,
    /// Listening sockets (truncated to [`MAX_SOCKETS`]).
    pub open_sockets: Vec<SocketAddr>,
}

/// Longest socket list sent in a [`Status`].
pub const MAX_SOCKETS: usize = 32;

/// Everything that can be said.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Message {
    /// Periodic status from any computer.
    Status(Status),
    /// "Would you vote for me in this term?" Changes nobody's state.
    PreVote {
        /// Proposed term.
        term: u64,
    },
    /// Positive answer to [`Message::PreVote`].
    PreVoteGranted {
        /// Proposed term.
        term: u64,
    },
    /// A real request for votes.
    RequestVote {
        /// Candidate's term.
        term: u64,
    },
    /// Answer to [`Message::RequestVote`].
    Vote {
        /// Voter's term.
        term: u64,
        /// Whether the vote was given.
        granted: bool,
        /// Every quota entry the voter knows.
        quota: Vec<WireEntry>,
        /// The voter's signature over this election, when granted.
        signature: Vec<u8>,
    },
    /// The leader's heartbeat.
    Beat {
        /// Leader's term.
        term: u64,
        /// Leader's monotonic clock at sending, echoed back in the ack.
        sent_ms: u64,
        /// Quota entries still being replicated.
        quota: Vec<WireEntry>,
        /// Signed votes proving that a majority elected the sender.
        proof: Vec<(NodeId, Vec<u8>)>,
    },
    /// Follower's answer to a beat.
    BeatAck {
        /// Follower's term; a higher one tells a stale leader to step down.
        term: u64,
        /// Echo of `sent_ms`.
        sent_ms: u64,
        /// Quota entries the follower has durably stored.
        stored: Vec<EntryId>,
    },
    /// "Do you know this file?"
    Query {
        /// Random request number, so an old answer cannot be replayed.
        request: u64,
        /// The file.
        key: FileKey,
    },
    /// Answer to [`Message::Query`]; empty means unknown.
    Answer {
        /// Request number.
        request: u64,
        /// Matching records.
        records: Vec<Record>,
    },
    /// A newly computed or newly judged file.
    Announce {
        /// The record.
        record: Record,
    },
}

/// A message plus its addressee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// Destination, or [`NodeId::BROADCAST`].
    pub to: NodeId,
    /// Payload.
    pub message: Message,
}
