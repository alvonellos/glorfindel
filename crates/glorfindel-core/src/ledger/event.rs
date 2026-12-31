//! What can be written in the ledger.
//!
//! NOTE(2026-12-31, Claude): events are facts ("this file had these hashes at
//! this time") and never instructions, so replaying them always gives the same
//! index. Never remove or repurpose a variant, because old ledgers still
//! contain it. New fields need `#[serde(default)]`.

use crate::hashing::Digests;
use crate::meta::{FileMeta, Millis};
use crate::priority::Tier;
use crate::verdict::Opinion;
use serde::{Deserialize, Serialize};

/// One ledger record: an event and when it was written.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// UTC milliseconds, from this computer's clock.
    #[serde(rename = "t")]
    pub time: Millis,
    /// What happened.
    #[serde(flatten)]
    pub event: Event,
}

/// Why a file was not hashed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum SkipReason {
    /// The operating system refused, with its message.
    Unreadable(String),
    /// The file changed while it was being read, so its hashes mean nothing.
    ChangedWhileReading,
    /// Reading it would have downloaded it from cloud storage.
    CloudOnly,
}

/// A fact worth keeping forever.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// A scan began.
    ScanStarted {
        /// Random identifier of the scan.
        scan: String,
        /// Random identifier of this installation.
        node: String,
        /// Program version.
        version: String,
        /// Folders being scanned, as encoded paths.
        roots: Vec<String>,
    },
    /// A file is new, or its contents or details changed.
    File {
        /// Encoded path (see [`crate::paths`]).
        path: String,
        /// Size, dates and identity.
        meta: FileMeta,
        /// Fast partial hash.
        fast: String,
        /// Full hashes.
        #[serde(flatten)]
        digests: Digests,
        /// Type detected from the contents.
        mime: String,
        /// Why it was scanned when it was.
        tier: Tier,
        /// The contents seem to hold a password or key. Only this yes or no is
        /// kept, never the secret or where in the file it is.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        secret: bool,
    },
    /// A file could not be hashed. It stays unknown.
    Skipped {
        /// Encoded path.
        path: String,
        /// The reason.
        #[serde(flatten)]
        reason: SkipReason,
    },
    /// A file recorded earlier no longer exists.
    Gone {
        /// Encoded path.
        path: String,
    },
    /// A scan reached the end of its queue.
    ScanFinished {
        /// Identifier from [`Event::ScanStarted`].
        scan: String,
        /// Number of files now recorded, across all scans.
        files: u64,
        /// Merkle root over every recorded path and its SHA-256, in path order.
        merkle_root: String,
    },
    /// An outside source gave its opinion about some contents.
    Verdict(Opinion),
    /// A request was sent to an outside source. Written before sending, so that
    /// a crash can never make us lose count of a daily allowance.
    Request {
        /// Short name of the source.
        source: String,
        /// What was asked about, usually a SHA-256.
        subject: String,
    },
    /// Something was done, or tried, about a file: flagged, quarantined, restored
    /// or deleted. Added on 2026-12-31 for the owner's quarantine feature.
    Remediation {
        /// Identifier that links the steps taken about one file.
        item: String,
        /// What was done, such as `quarantine`.
        action: String,
        /// Encoded path of the file.
        path: String,
        /// SHA-256 of the file at that moment.
        sha256: String,
        /// Who asked for it, such as `user` or the name of a source.
        source: String,
        /// Why it was done.
        reason: String,
        /// How it went, including any error.
        detail: String,
    },
    /// A free-text remark for the history.
    Note {
        /// The remark.
        text: String,
    },
}
