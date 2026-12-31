//! Hash-only malware reputation lookups for glorfindel.
//!
//! 2026-12-31 (Claude, for alvonellos): the rule this crate exists to enforce is that
//! **lookups never send file contents**. Remote sources accept a [`struct@Hash`] and
//! nothing else, and the [`Engine`] cannot upload. The single exception is
//! [`submit`], which a person has to run by hand and confirm for one file.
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

#[cfg(all(feature = "fake-services", not(debug_assertions)))]
compile_error!("fake-services is for tests and must never be in a release build");

pub mod config;
pub mod core_bridge;
mod engine;
mod hash;
mod log;
mod ratelimit;
pub mod secrets;
pub mod setup;
pub mod sources;
pub mod submit;
mod verdict;

pub use engine::{Engine, EnginePolicy, Report};
pub use hash::{FileKind, Hash, HashAlgo, HashError};
pub use log::{Journal, LogEntry, RequestLog};
pub use ratelimit::{Clock, Limit, RateLimiter, SystemClock};
pub use verdict::{Digests, Finding, SourceId, Verdict};
