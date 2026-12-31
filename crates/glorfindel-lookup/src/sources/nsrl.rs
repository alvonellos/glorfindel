//! NIST NSRL, offline: query a downloaded RDSv3 SQLite set. Nothing leaves the
//! machine. Get the files from <https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl>
//!
//! 2026-12-31 (Claude): the RDS ships a `FILE` table with upper-case hex. Check
//! it has an index on the column you search, or each lookup scans the table.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags, OptionalExtension};

use super::{Source, SourceError};
use crate::{Finding, Hash, SourceId, Verdict};

/// A read-only handle on an NSRL database.
#[derive(Debug)]
pub struct Nsrl {
    db: Mutex<Connection>,
}

fn transport(e: rusqlite::Error) -> SourceError {
    SourceError::Transport(e.to_string())
}

impl Nsrl {
    /// Open read-only and verify the expected table is there.
    pub fn open(path: &Path) -> Result<Self, SourceError> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(transport)?;
        db.prepare("SELECT file_name, md5, sha1, sha256 FROM FILE LIMIT 0")
            .map_err(transport)?;
        Ok(Nsrl { db: Mutex::new(db) })
    }
}

impl Source for Nsrl {
    fn id(&self) -> SourceId {
        SourceId::Nsrl
    }

    fn is_remote(&self) -> bool {
        false
    }

    fn query(&self, hash: &Hash) -> Result<Finding, SourceError> {
        // The column name comes from a fixed enum, never from input.
        let sql = format!(
            "SELECT file_name FROM FILE WHERE {} = ?1 LIMIT 1",
            hash.algo().name()
        );
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let found: Option<Option<String>> = db
            .query_row(&sql, [hash.as_str().to_ascii_uppercase()], |row| row.get(0))
            .optional()
            .map_err(transport)?;
        let (verdict, label) = match found {
            Some(name) => (Verdict::Known, name),
            None => (Verdict::Unknown, None),
        };
        Ok(Finding {
            label,
            ..Finding::new(self.id(), verdict)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rds.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE FILE (file_name TEXT, md5 TEXT, sha1 TEXT, sha256 TEXT)")
            .unwrap();
        db.execute(
            "INSERT INTO FILE VALUES ('calc.exe', ?1, ?2, ?3)",
            ["A".repeat(32), "B".repeat(40), "C".repeat(64)],
        )
        .unwrap();
        (dir, path)
    }

    #[test]
    fn finds_every_digest_type() {
        let (_dir, path) = fixture();
        let nsrl = Nsrl::open(&path).unwrap();
        for hex in ["a".repeat(32), "b".repeat(40), "c".repeat(64)] {
            let f = nsrl.query(&hex.parse().unwrap()).unwrap();
            assert_eq!(f.verdict, Verdict::Known);
            assert_eq!(f.label.as_deref(), Some("calc.exe"));
        }
    }

    #[test]
    fn misses_are_unknown_and_local() {
        let (_dir, path) = fixture();
        let nsrl = Nsrl::open(&path).unwrap();
        assert!(!nsrl.is_remote());
        let f = nsrl.query(&"d".repeat(64).parse().unwrap()).unwrap();
        assert_eq!(f.verdict, Verdict::Unknown);
    }

    #[test]
    fn wrong_or_missing_database_fails_to_open() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Nsrl::open(&dir.path().join("none.db")).is_err());
        let empty = dir.path().join("empty.db");
        Connection::open(&empty)
            .unwrap()
            .execute_batch("CREATE TABLE t(x)")
            .unwrap();
        assert!(Nsrl::open(&empty).is_err());
    }
}
