//! The one error type used across the crate.
//!
//! NOTE(2026-12-31, Claude): ledger damage gets its own variants instead of a
//! generic I/O error, because "someone changed the history" and "the disk is
//! full" need very different reactions.

use std::path::PathBuf;

/// Shorthand for results in this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong in the engine.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The file involved.
        path: PathBuf,
        /// What the operating system said.
        source: std::io::Error,
    },
    /// SQLite refused an operation.
    #[error("database: {0}")]
    Sql(#[from] rusqlite::Error),
    /// A record could not be encoded or decoded.
    #[error("record: {0}")]
    Json(#[from] serde_json::Error),
    /// The ledger's hash chain does not add up, so its history was altered or damaged.
    #[error("ledger is corrupt at record {seq}: {reason}")]
    LedgerCorrupt {
        /// Zero-based number of the first bad record.
        seq: u64,
        /// What was wrong with it.
        reason: String,
    },
    /// The search index has seen records that the ledger no longer holds.
    #[error(
        "ledger does not match its index: {reason}. If the index is the damaged one, run `glorfindel rebuild`"
    )]
    LedgerRolledBack {
        /// How the two disagree.
        reason: String,
    },
    /// An event was refused before it reached the ledger, because the index could
    /// never have stored it.
    #[error("event refused: {0}")]
    InvalidEvent(&'static str),
    /// Another process has the ledger open.
    #[error("another glorfindel process is using {0}")]
    Locked(PathBuf),
    /// The configuration file is not valid.
    #[error("configuration: {0}")]
    Config(String),
    /// A public timestamp could not be made.
    #[error("timestamp: {0}")]
    Timestamp(&'static str),
}

impl Error {
    /// Attach a path to an I/O error.
    ///
    /// ```
    /// use glorfindel_core::Error;
    /// let e = Error::io("missing.txt", std::io::ErrorKind::NotFound.into());
    /// assert!(e.to_string().starts_with("missing.txt: "));
    /// ```
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
