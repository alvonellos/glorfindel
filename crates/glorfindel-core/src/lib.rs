//! # glorfindel-core
//!
//! The engine behind the `glorfindel` scanner. It reads files, never changes
//! them, and never sends them anywhere. The one thing it can add to a scanned
//! folder is a small [`marker`] file, and only when asked.
//!
//! How the pieces fit together:
//!
//! 1. [`discover`] finds what matters most: running programs, startup items and
//!    desktop shortcuts.
//! 2. [`priority`] orders everything else.
//! 3. [`queue`] keeps that order on disk, so a scan can stop and resume.
//! 4. [`hashing`] turns a file into its set of hashes in one read.
//! 5. [`ledger`] records the result in an append-only, hash-chained file. This
//!    is the single source of truth.
//! 6. [`index`] is a SQLite copy of the ledger for searching. It can be deleted
//!    and rebuilt at any time.
//! 7. [`scan`] runs the whole thing, and [`store`] opens it all consistently.
//!
//! A file with no verdict is *unknown*. Nothing in this crate calls it clean.
//!
//! ## Comment convention
//!
//! `NOTE(date, author)` comments record when a decision was made, by whom, and
//! why. "Claude" is the AI pair programmer, working from the repository owner's
//! specification.
//!
//! NOTE(2026-12-31, Claude): split into a library and a thin command-line
//! program so that the later terminal interface and network node reuse the same
//! tested engine.

pub mod config;
pub mod discover;
pub mod error;
pub mod filetype;
pub mod hashing;
pub mod index;
pub mod ledger;
pub mod marker;
pub mod merkle;
pub mod meta;
pub mod paths;
pub mod priority;
pub mod queue;
pub mod scan;
pub mod score;
pub mod secrets;
pub mod store;
pub mod timestamp;
pub mod verdict;

pub use error::{Error, Result};
