//! Append-only request log, one JSON object per line.
//!
//! alvonellos's rule (2026-12-31): log every request. API keys are never part of an
//! entry: [`LogEntry`] has no field that could hold one.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::SourceId;

/// One attempted lookup, including ones refused by the rate limiter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Unix seconds.
    pub at: u64,
    /// Source asked.
    pub source: SourceId,
    /// Hex digest asked about.
    pub hash: String,
    /// `sent`, `found`, `not_found`, `rate_limited` or `error: ...`.
    pub outcome: String,
    /// Wall time of the request.
    pub millis: u64,
}

/// Anything that can record a request. The engine calls this with `sent`
/// *before* anything leaves the machine, and does not send if it fails.
pub trait Journal: Send + Sync {
    /// Record one entry durably.
    fn record(&self, entry: &LogEntry) -> io::Result<()>;
}

/// Writes entries to a file, or nowhere.
#[derive(Debug, Default)]
pub struct RequestLog {
    file: Option<Mutex<File>>,
}

impl RequestLog {
    /// Append to `path`, creating it if needed.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(RequestLog {
            file: Some(Mutex::new(file)),
        })
    }

    /// Drop all entries. For tests and local-only use.
    pub fn disabled() -> Self {
        Self::default()
    }
}

impl Journal for RequestLog {
    /// Append one entry and flush it.
    fn record(&self, entry: &LogEntry) -> io::Result<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        let mut line = serde_json::to_vec(entry).map_err(io::Error::other)?;
        line.push(b'\n');
        let mut file = file.lock().unwrap_or_else(|p| p.into_inner());
        file.write_all(&line)?;
        file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(outcome: &str) -> LogEntry {
        LogEntry {
            at: 1,
            source: SourceId::Circl,
            hash: "a".repeat(64),
            outcome: outcome.into(),
            millis: 2,
        }
    }

    #[test]
    fn appends_across_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("requests.jsonl");
        RequestLog::open(&path)
            .unwrap()
            .record(&entry("sent"))
            .unwrap();
        RequestLog::open(&path)
            .unwrap()
            .record(&entry("found"))
            .unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        let back: Vec<LogEntry> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(back, vec![entry("sent"), entry("found")]);
    }

    #[test]
    fn newlines_in_errors_cannot_forge_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("requests.jsonl");
        RequestLog::open(&path)
            .unwrap()
            .record(&entry("error: a\nb"))
            .unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap().lines().count(), 1);
    }

    #[test]
    fn disabled_log_accepts_everything() {
        assert!(RequestLog::disabled().record(&entry("sent")).is_ok());
    }

    #[test]
    fn open_fails_for_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(RequestLog::open(dir.path()).is_err());
    }
}
