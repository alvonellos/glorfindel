//! LAN clustering for glorfindel: pairing, leader election, heartbeats,
//! quota replication, peer lookup and sharding.
//!
//! 2026-12-31, Claude (for alvonellos). Why: alvonellos wants up to five computers to
//! share one virus-hash database, with exactly one of them (the leader) talking
//! to VirusTotal. Idea: keep every decision in a *sans-I/O* state machine
//! ([`node::Node`]) that is fed time and messages and returns actions, so that
//! network splits and crashes can be simulated thousands of times in tests.
//! Sockets live only in [`udp`].
//!
//! # Guarantees
//! * At most one node holds a valid leader lease at any instant, including
//!   during network splits (assumes clocks tick at roughly the same *rate*;
//!   their wall-clock values may differ freely).
//! * A quota reservation is granted only after a quorum has stored it, so a
//!   new leader always learns how much VirusTotal quota is already spent.
//! * A peer can never make a file look clean: see [`lookup`].
//!
//! # Example
//! A single computer is its own quorum and leads on the first tick.
//! ```
//! use glorfindel_net::prelude::*;
//! let me = Identity::from_seed([7; 32]);
//! let roster = Roster::new(vec![Member::new(me.id(), "solo", 100)], None).unwrap();
//! let mut node = Node::new(me, roster, NetConfig::default(),
//!     MemStore::default(), MemCache::default(), Now::new(0, 0)).unwrap();
//! node.tick(Now::new(0, 0));
//! assert!(node.is_leader(Now::new(0, 0)));
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cert;
pub mod config;
pub mod identity;
pub mod lookup;
pub mod message;
pub mod node;
pub mod pairing;
pub mod quota;
pub mod roster;
pub mod seal;
pub mod shard;
pub mod snmp;
pub mod store;
pub mod udp;

/// The types most callers need.
pub mod prelude {
    pub use crate::config::{NetConfig, QuotaLimits};
    pub use crate::identity::{Identity, NodeId};
    pub use crate::lookup::{FileKey, HashCache, MemCache, Record, Resolution, Source, Verdict};
    pub use crate::message::{Message, Status};
    pub use crate::node::{Action, Event, Node, Now};
    pub use crate::roster::{Member, Roster};
    pub use crate::store::{Durable, FileStore, MemStore, StateStore};
}
