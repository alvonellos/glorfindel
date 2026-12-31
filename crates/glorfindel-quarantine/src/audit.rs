//! Append-only record of every remediation step.
//!
//! 2026-12-31: the ledger is the source of truth, so this is a trait. The core
//! ledgerkv implements it; [`JsonlAudit`] is the stand-in until then.

use std::io::{self, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// What happened or is about to happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// About to move a file to the vault.
    QuarantineStart,
    /// File is in the vault.
    Quarantined,
    /// About to restore.
    RestoreStart,
    /// File is back.
    Restored,
    /// About to delete a vault copy for good.
    PurgeStart,
    /// Vault copy is gone.
    Purged,
    /// The action was refused or failed.
    Failed,
    /// About to repair an interrupted move.
    RecoverStart,
    /// An interrupted move was repaired.
    Recovered,
}

/// One ledger record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Seconds since the Unix epoch.
    pub at: u64,
    /// Remediation row id.
    pub item: i64,
    /// What happened.
    pub action: Action,
    /// Original path, readable form.
    pub path: String,
    /// Judged digest.
    pub sha256: String,
    /// Who flagged the file.
    pub source: String,
    /// Why it was flagged.
    pub reason: String,
    /// Error text or other context.
    pub detail: String,
}

/// Somewhere durable to put events.
pub trait AuditLog {
    /// Store one event. Returning an error stops the action.
    fn append(&self, event: &AuditEvent) -> io::Result<()>;
}

/// One JSON object per line, flushed to disk on every write.
pub struct JsonlAudit {
    path: PathBuf,
}

impl JsonlAudit {
    /// Log to `path`, creating it on first use.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Read every event back.
    pub fn read(&self) -> io::Result<Vec<AuditEvent>> {
        std::fs::read_to_string(&self.path)?
            .lines()
            .map(|l| serde_json::from_str(l).map_err(io::Error::other))
            .collect()
    }
}

impl AuditLog for JsonlAudit {
    fn append(&self, event: &AuditEvent) -> io::Result<()> {
        let mut line = serde_json::to_vec(event).map_err(io::Error::other)?;
        line.push(b'\n');
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(&line)?;
        file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(item: i64) -> AuditEvent {
        AuditEvent {
            at: 1,
            item,
            action: Action::Quarantined,
            path: "/a\nb".into(),
            sha256: "ff".into(),
            source: "s".into(),
            reason: "r".into(),
            detail: String::new(),
        }
    }

    #[test]
    fn events_append_in_order_and_newlines_are_escaped() {
        let dir = tempfile::tempdir().unwrap();
        let log = JsonlAudit::new(dir.path().join("a.jsonl"));
        log.append(&event(1)).unwrap();
        log.append(&event(2)).unwrap();
        assert_eq!(log.read().unwrap(), vec![event(1), event(2)]);
    }

    #[test]
    fn unwritable_log_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(JsonlAudit::new(dir.path()).append(&event(1)).is_err());
    }

    #[test]
    fn damaged_log_is_an_error_not_silently_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.jsonl");
        std::fs::write(&path, "not json\n").unwrap();
        assert!(JsonlAudit::new(path).read().is_err());
    }
}
