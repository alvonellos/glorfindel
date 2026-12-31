//! Known-bad hash lists downloaded in bulk, searched on this computer, with a
//! count of how often each hash is asked for and found.
//!
//! 2026-12-31 (Claude, for alvonellos): expiry is something a caller asks for, never
//! automatic. A definition nobody has hit is not a definition that is wrong.

use std::io::BufRead;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use super::{Source, SourceError};
use crate::{Finding, Hash, HashAlgo, SourceId, Verdict};

/// What an import did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Imported {
    /// Hashes not held before.
    pub added: u64,
    /// Lines that are neither a hash nor a comment.
    pub rejected: u64,
}

/// How often one hash was asked about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Times asked.
    pub queries: u64,
    /// Times it was on a list.
    pub hits: u64,
}

/// The local database.
#[derive(Debug)]
pub struct HashList {
    db: Mutex<Connection>,
}

fn failed(e: impl std::fmt::Display) -> SourceError {
    SourceError::Transport(e.to_string())
}

impl HashList {
    /// Open or create the database.
    pub fn open(path: &Path) -> Result<Self, SourceError> {
        let db = Connection::open(path).map_err(failed)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS listed (hash TEXT PRIMARY KEY, list TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS stats (hash TEXT PRIMARY KEY,
                 queries INTEGER NOT NULL, hits INTEGER NOT NULL, last INTEGER NOT NULL);",
        )
        .map_err(failed)?;
        Ok(HashList { db: Mutex::new(db) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Import a SHA-256 list: one hash per line, or CSV rows holding one, as
    /// MalwareBazaar publishes them. Lines starting with `#` are comments. A
    /// line without a SHA-256 is rejected, because lookups use nothing else: an
    /// MD5 or SHA-1 entry would never match. Importing is all or nothing.
    pub fn import(&self, reader: impl BufRead, list: &str) -> Result<Imported, SourceError> {
        let mut done = Imported::default();
        let mut db = self.db();
        let tx = db.transaction().map_err(failed)?;
        {
            let mut insert = tx
                .prepare("INSERT OR IGNORE INTO listed (hash, list) VALUES (?1, ?2)")
                .map_err(failed)?;
            for line in reader.lines() {
                let line = line.map_err(failed)?;
                let text = line.trim();
                if text.is_empty() || text.starts_with('#') {
                    continue;
                }
                let sha256 = text
                    .split(',')
                    .filter_map(|f| f.trim().trim_matches('"').parse::<Hash>().ok())
                    .find(|h| h.algo() == HashAlgo::Sha256);
                match sha256 {
                    Some(hash) => {
                        let rows = insert.execute(params![hash.as_str(), list]);
                        done.added += rows.map_err(failed)? as u64;
                    }
                    None => done.rejected += 1,
                }
            }
        }
        tx.commit().map_err(failed)?;
        Ok(done)
    }

    fn listed(db: &Connection, hash: &Hash) -> Result<Finding, SourceError> {
        let list: Option<String> = db
            .query_row(
                "SELECT list FROM listed WHERE hash = ?1",
                [hash.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?;
        let verdict = if list.is_some() {
            Verdict::Malicious {
                detections: 1,
                engines: 1,
            }
        } else {
            Verdict::Unknown
        };
        Ok(Finding {
            label: list,
            ..Finding::new(SourceId::HashList, verdict)
        })
    }

    /// Counts for one hash.
    pub fn stats(&self, hash: &Hash) -> Result<Stats, SourceError> {
        self.db()
            .query_row(
                "SELECT queries, hits FROM stats WHERE hash = ?1",
                [hash.as_str()],
                |row| {
                    Ok(Stats {
                        queries: row.get::<_, i64>(0)? as u64,
                        hits: row.get::<_, i64>(1)? as u64,
                    })
                },
            )
            .optional()
            .map(Option::unwrap_or_default)
            .map_err(failed)
    }

    /// Forget hashes last asked before `idle_since` (Unix seconds) whose
    /// hits-per-query ratio is below `min_ratio`: both their counts and their
    /// list entry. Hashes never asked about are kept. Returns how many went.
    pub fn expire(&self, min_ratio: f64, idle_since: u64) -> Result<usize, SourceError> {
        let mut db = self.db();
        let tx = db.transaction().map_err(failed)?;
        let cold = "SELECT hash FROM stats WHERE last < ?1 AND hits < ?2 * queries";
        let at = i64::try_from(idle_since).unwrap_or(i64::MAX);
        tx.execute(
            &format!("DELETE FROM listed WHERE hash IN ({cold})"),
            params![at, min_ratio],
        )
        .map_err(failed)?;
        let gone = tx
            .execute(
                &format!("DELETE FROM stats WHERE hash IN ({cold})"),
                params![at, min_ratio],
            )
            .map_err(failed)?;
        tx.commit().map_err(failed)?;
        Ok(gone)
    }
}

impl Source for HashList {
    fn id(&self) -> SourceId {
        SourceId::HashList
    }

    fn is_remote(&self) -> bool {
        false
    }

    fn query(&self, hash: &Hash) -> Result<Finding, SourceError> {
        let db = self.db();
        let finding = Self::listed(&db, hash)?;
        let hit = finding.verdict != Verdict::Unknown;
        db.execute(
            "INSERT INTO stats VALUES (?1, 1, ?2, unixepoch())
             ON CONFLICT(hash) DO UPDATE SET
                 queries = queries + 1, hits = hits + ?2, last = unixepoch()",
            params![hash.as_str(), i64::from(hit)],
        )
        .map_err(failed)?;
        Ok(finding)
    }

    fn recheck(&self, hash: &Hash) -> Option<Result<Finding, SourceError>> {
        Some(Self::listed(&self.db(), hash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list() -> (tempfile::TempDir, HashList) {
        let dir = tempfile::tempdir().unwrap();
        let list = HashList::open(&dir.path().join("hashes.db")).unwrap();
        (dir, list)
    }

    fn hash(c: &str) -> Hash {
        c.repeat(64).parse().unwrap()
    }

    #[test]
    fn imports_the_published_format() {
        let (_dir, list) = list();
        let text = format!(
            "# comment\n\n\"{}\"\n{}\n{}\njunk\n",
            "a".repeat(64),
            "B".repeat(32),
            "a".repeat(64)
        );
        let done = list.import(text.as_bytes(), "bazaar").unwrap();
        // The MD5 line and the junk line can never match.
        assert_eq!((done.added, done.rejected), (1, 2));
        let found = list.query(&hash("a")).unwrap();
        assert!(matches!(found.verdict, Verdict::Malicious { .. }));
        assert_eq!(found.label.as_deref(), Some("bazaar"));
        assert_eq!(list.query(&hash("c")).unwrap().verdict, Verdict::Unknown);
    }

    #[test]
    fn takes_the_sha256_out_of_a_csv_row() {
        let (_dir, list) = list();
        let row = format!(
            "\"2026-12-31 00:00:00\", \"{}\", \"{}\", \"x.exe\"\n",
            "a".repeat(64),
            "b".repeat(32)
        );
        let done = list.import(row.as_bytes(), "l").unwrap();
        assert_eq!((done.added, done.rejected), (1, 0));
        assert!(list.recheck(&hash("a")).unwrap().unwrap().label.is_some());
        assert_eq!(list.stats(&hash("a")).unwrap(), Stats::default());
    }

    #[test]
    fn counts_queries_and_hits() {
        let (_dir, list) = list();
        list.import(hash("a").as_str().as_bytes(), "l").unwrap();
        for _ in 0..3 {
            list.query(&hash("a")).unwrap();
        }
        list.query(&hash("b")).unwrap();
        let held = list.stats(&hash("a")).unwrap();
        assert_eq!((held.queries, held.hits), (3, 3));
        let missed = list.stats(&hash("b")).unwrap();
        assert_eq!((missed.queries, missed.hits), (1, 0));
        assert_eq!(list.stats(&hash("c")).unwrap(), Stats::default());
    }

    #[test]
    fn expiry_removes_only_cold_and_idle_hashes() {
        let (_dir, list) = list();
        let both = format!("{}\n{}", hash("a"), hash("d"));
        list.import(both.as_bytes(), "l").unwrap();
        list.query(&hash("a")).unwrap();
        list.query(&hash("b")).unwrap();
        // Still recent: nothing goes.
        assert_eq!(list.expire(0.5, 0).unwrap(), 0);
        assert_eq!(list.expire(0.5, u64::MAX).unwrap(), 1);
        assert_eq!(list.stats(&hash("b")).unwrap(), Stats::default());
        for kept in ["a", "d"] {
            let verdict = list.query(&hash(kept)).unwrap().verdict;
            assert!(matches!(verdict, Verdict::Malicious { .. }), "{kept}");
        }
    }

    #[test]
    fn unusable_path_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(HashList::open(dir.path()).is_err());
    }
}
