//! Plain data types shared by the store and the engine.

use std::path::{Path, PathBuf};

/// Everything that can go wrong. Each variant names what was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Database failure.
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    /// Filesystem failure.
    #[error("file system: {0}")]
    Io(#[from] std::io::Error),
    /// The action was not covered by a [`crate::Confirmation`].
    #[error("item {0} was not confirmed")]
    NotConfirmed(i64),
    /// No row with this id.
    #[error("no item with id {0}")]
    NotFound(i64),
    /// The item is in a state that does not allow this action.
    #[error("item {id} is {state:?}, which does not allow this action")]
    WrongState {
        /// Row id.
        id: i64,
        /// Current state.
        state: State,
    },
    /// The user unticked the box.
    #[error("item {0} is not selected")]
    NotSelected(i64),
    /// Operating system path, the vault, or another protected place.
    #[error("refusing to touch protected path {0}")]
    Protected(PathBuf),
    /// Signed by the operating system vendor.
    #[error("refusing to touch a signed operating system file: {0}")]
    OsSigned(PathBuf),
    /// The signature could not be checked, so nothing was done.
    #[error("cannot check the signature, so the file was left alone: {0}")]
    SignatureUnknown(std::io::Error),
    /// Symlinks, directories and devices are never quarantined.
    #[error("not a regular file: {0}")]
    NotRegularFile(PathBuf),
    /// The file on disk no longer has the hash that was judged.
    #[error("file changed since it was flagged: {0}")]
    HashMismatch(PathBuf),
    /// Something already exists where a file would be written.
    #[error("refusing to overwrite {0}")]
    WouldOverwrite(PathBuf),
    /// The vault entry is damaged or not ours.
    #[error("vault entry is corrupt: {0}")]
    CorruptVault(PathBuf),
    /// A digest that is not 64 hex characters.
    #[error("not a SHA-256 digest: {0:?}")]
    BadDigest(String),
}

/// What a scanner or definition source thinks of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Listed as good. Never overrides another source's bad verdict.
    Good,
    /// Nobody knows. Nothing is flagged.
    Unknown,
    /// Listed, but left unticked for a person to decide.
    Suspicious,
    /// Listed and ticked for quarantine.
    Bad,
}

/// One judgement about one file.
#[derive(Debug, Clone)]
pub struct Finding {
    /// Where the file is.
    pub path: PathBuf,
    /// Lower-case hex SHA-256 of the judged bytes.
    pub sha256: String,
    /// The judgement.
    pub verdict: Verdict,
    /// Who said so, for example `malwarebazaar`.
    pub source: String,
    /// Human readable reason.
    pub reason: String,
    /// How much speaks against the file, from 0 to 100, for the removal rule.
    pub score: Option<u8>,
}

impl Finding {
    /// Build a finding.
    pub fn new(
        path: impl AsRef<Path>,
        sha256: impl Into<String>,
        verdict: Verdict,
        source: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            sha256: sha256.into().to_ascii_lowercase(),
            verdict,
            source: source.into(),
            reason: reason.into(),
            score: None,
        }
    }

    /// Add a score, so that a rule can apply to this file.
    pub fn with_score(mut self, score: u8) -> Self {
        self.score = Some(score);
        self
    }
}

/// Life cycle of a flagged file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Waiting for a confirmation.
    Flagged,
    /// A move was started and not finished. See [`crate::Engine::recover`].
    InProgress,
    /// The file is in the vault.
    Quarantined,
    /// The file was put back.
    Restored,
    /// The vault copy was permanently deleted.
    Purged,
}

impl State {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            State::Flagged => "flagged",
            State::InProgress => "in_progress",
            State::Quarantined => "quarantined",
            State::Restored => "restored",
            State::Purged => "purged",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        [
            State::Flagged,
            State::InProgress,
            State::Quarantined,
            State::Restored,
            State::Purged,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }
}

/// One row of the `remediation` table, as a user interface needs it.
#[derive(Debug, Clone)]
pub struct Item {
    /// Row id.
    pub id: i64,
    /// Original location.
    pub path: PathBuf,
    /// Digest that was judged.
    pub sha256: String,
    /// The tick box.
    pub selected: bool,
    /// Life cycle state.
    pub state: State,
    /// Who flagged it.
    pub source: String,
    /// Why.
    pub reason: String,
    /// Temporary name beside the original while a move is running.
    pub staged_path: Option<PathBuf>,
    /// Location in the vault once quarantined.
    pub vault_path: Option<PathBuf>,
    /// Last failure, shown next to the item.
    pub last_error: Option<String>,
}
