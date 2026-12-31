//! Hash-only malware reputation lookups for glorfindel.
//!
//! 2026-12-31 (Claude, for alvonellos): the rule this crate exists to enforce is that
//! **file contents never leave the machine**. Remote sources accept a [`Hash`]
//! and nothing else, so there is no code path that could upload a file. ClamAV
//! is the one source that reads files, and it runs locally.
//!
//! A "not found" answer is [`Verdict::Unknown`], never "clean".
//!
//! ```
//! use glorfindel_lookup::{Engine, FileKind, Hash, Verdict};
//!
//! // An engine with no sources knows nothing, and says so.
//! let hash: Hash = "d41d8cd98f00b204e9800998ecf8427e".parse().unwrap();
//! let report = Engine::new(Default::default()).lookup(&hash, FileKind::Executable);
//! assert_eq!(report.verdict, Verdict::Unknown);
//! assert!(!report.complete);
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod core_bridge;
mod engine;
mod hash;
mod log;
mod ratelimit;
pub mod secrets;
pub mod setup;
pub mod sources;
mod verdict;

pub use engine::{Engine, EnginePolicy, Report};
pub use hash::{FileKind, Hash, HashAlgo, HashError};
pub use log::{Journal, LogEntry, RequestLog};
pub use ratelimit::{Clock, Limit, RateLimiter, SystemClock};
pub use verdict::{Digests, Finding, SourceId, Verdict};
