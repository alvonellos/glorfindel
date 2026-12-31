//! The list of things still to scan, kept on disk.
//!
//! NOTE(2026-12-31, Claude): the owner wants to know what has been scanned
//! without keeping it in memory. Marking folders on the scanned disk was one
//! idea, but that changes the user's files and malware could fake the marks. A
//! small SQLite file in our own data folder does the same job. The idea comes
//! from `frontier.rs` in the owner's earlier code.
//!
//! This file is working state, not history. Losing it only means a scan starts
//! over, so it trades safety for speed.

use crate::error::Result;
use crate::priority::Tier;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// One folder to open or file to hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// Encoded path (see [`crate::paths`]).
    pub path: String,
    /// Whether this is a folder.
    pub folder: bool,
    /// Which group it belongs to.
    pub tier: Tier,
    /// Order within the group, highest first.
    pub score: i64,
    /// Inside a folder the user marked as important.
    pub hot: bool,
}

/// A scan that has not finished.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unfinished {
    /// The scan's identifier.
    pub scan: String,
    /// What it covers, as given to [`Queue::begin`].
    pub scope: String,
}

/// The on-disk queue.
pub struct Queue {
    db: Connection,
}

const WAITING: i64 = 0;
const TAKEN: i64 = 1;
const DONE: i64 = 2;

impl Queue {
    /// Open or create the queue. Work that was in progress during a crash goes
    /// back in line.
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS scan (id TEXT NOT NULL, scope TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS item (
                 id INTEGER PRIMARY KEY,
                 path TEXT NOT NULL UNIQUE,
                 folder INTEGER NOT NULL,
                 tier INTEGER NOT NULL,
                 score INTEGER NOT NULL,
                 hot INTEGER NOT NULL,
                 state INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS item_next
                 ON item (tier, score DESC, id) WHERE state = 0;",
        )?;
        db.execute(
            "UPDATE item SET state = ?1 WHERE state = ?2",
            [WAITING, TAKEN],
        )?;
        Ok(Self { db })
    }

    /// The scan this queue belongs to, if it has not finished.
    pub fn unfinished(&self) -> Result<Option<Unfinished>> {
        Ok(self
            .db
            .query_row("SELECT id, scope FROM scan", [], |row| {
                Ok(Unfinished {
                    scan: row.get(0)?,
                    scope: row.get(1)?,
                })
            })
            .optional()?)
    }

    /// Forget everything and start a new scan.
    pub fn begin(&mut self, scan: &str, scope: &str) -> Result<()> {
        self.clear()?;
        self.db.execute(
            "INSERT INTO scan (id, scope) VALUES (?1, ?2)",
            [scan, scope],
        )?;
        Ok(())
    }

    /// Forget everything, because the scan finished.
    pub fn clear(&mut self) -> Result<()> {
        self.db
            .execute_batch("BEGIN; DELETE FROM scan; DELETE FROM item; COMMIT;")?;
        Ok(())
    }

    /// Add items and mark others as finished, in one step.
    ///
    /// An item already present is left alone, so the first and most urgent
    /// reason to scan a file wins.
    pub fn update(&mut self, add: &[Item], finished: &[String]) -> Result<()> {
        let tx = self.db.transaction()?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO item (path, folder, tier, score, hot) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (path) DO NOTHING",
            )?;
            for item in add {
                insert.execute(params![
                    item.path,
                    item.folder,
                    item.tier.number(),
                    item.score,
                    item.hot
                ])?;
            }
            let mut finish = tx.prepare_cached("UPDATE item SET state = ?1 WHERE path = ?2")?;
            for path in finished {
                finish.execute(params![DONE, path])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Take the most urgent items off the queue, all from one tier and none less
    /// urgent than `least`.
    ///
    /// Staying within one tier matters because opening a folder can turn up
    /// something more urgent than whatever is next in line now.
    pub fn take(&mut self, limit: usize, least: Tier) -> Result<Vec<Item>> {
        let mut statement = self.db.prepare_cached(
            "UPDATE item SET state = 1 WHERE id IN (
                 SELECT id FROM item WHERE state = 0 AND tier = (
                     SELECT min(tier) FROM item WHERE state = 0 AND tier <= ?2
                 ) ORDER BY score DESC, id LIMIT ?1
             ) RETURNING path, folder, tier, score, hot, id",
        )?;
        let mut rows: Vec<(i64, Item)> = statement
            .query_map([limit as i64, least.number()], |row| {
                let item = Item {
                    path: row.get(0)?,
                    folder: row.get(1)?,
                    tier: Tier::from_number(row.get(2)?),
                    score: row.get(3)?,
                    hot: row.get(4)?,
                };
                Ok((row.get(5)?, item))
            })?
            .collect::<rusqlite::Result<_>>()?;
        // SQLite does not promise any order for returned rows.
        rows.sort_by_key(|(id, item)| (-item.score, *id));
        Ok(rows.into_iter().map(|(_, item)| item).collect())
    }

    /// Whether this scan has already met a path.
    pub fn contains(&self, path: &str) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached("SELECT 1 FROM item WHERE path = ?1")?
            .exists([path])?)
    }

    /// How many items are not finished yet.
    pub fn remaining(&self) -> Result<u64> {
        Ok(self.db.query_row(
            "SELECT count(*) FROM item WHERE state != ?1",
            [DONE],
            |row| row.get(0),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(path: &str, tier: Tier, score: i64) -> Item {
        Item {
            path: path.into(),
            folder: false,
            tier,
            score,
            hot: false,
        }
    }

    fn paths(items: Vec<Item>) -> Vec<String> {
        items.into_iter().map(|i| i.path).collect()
    }

    #[test]
    fn urgent_items_come_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut queue = Queue::open(&dir.path().join("q")).unwrap();
        let add = [
            item("old program", Tier::Program, 0),
            item("document", Tier::File, 7),
            item("new program", Tier::Program, 6),
            item("running", Tier::Running, 0),
            item("second old program", Tier::Program, 0),
        ];
        queue.update(&add, &[]).unwrap();
        let mut take = |limit, least| paths(queue.take(limit, least).unwrap());
        assert_eq!(take(9, Tier::File), ["running"], "one tier at a time");
        assert_eq!(take(2, Tier::File), ["new program", "old program"]);
        assert_eq!(take(9, Tier::File), ["second old program"]);
        assert!(
            take(9, Tier::Folder).is_empty(),
            "nothing that urgent is left"
        );
        assert_eq!(take(9, Tier::File), ["document"]);
        assert!(take(9, Tier::File).is_empty());
    }

    #[test]
    fn the_first_reason_to_scan_a_file_wins() {
        let dir = tempfile::tempdir().unwrap();
        let mut queue = Queue::open(&dir.path().join("q")).unwrap();
        queue.update(&[item("x", Tier::Running, 1)], &[]).unwrap();
        queue.update(&[item("x", Tier::File, 0)], &[]).unwrap();
        assert_eq!(
            queue.take(9, Tier::File).unwrap(),
            [item("x", Tier::Running, 1)]
        );
        queue
            .update(&[item("x", Tier::File, 0)], &["x".into()])
            .unwrap();
        assert!(
            queue.take(9, Tier::File).unwrap().is_empty(),
            "finished items stay finished"
        );
        assert!(queue.contains("x").unwrap());
        assert!(!queue.contains("y").unwrap());
    }

    #[test]
    fn a_crash_puts_taken_items_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q");
        let mut queue = Queue::open(&path).unwrap();
        assert_eq!(queue.unfinished().unwrap(), None);
        queue.begin("scan-1", "scope").unwrap();
        let add = [item("a", Tier::File, 0), item("b", Tier::File, 0)];
        queue.update(&add, &[]).unwrap();
        queue.take(2, Tier::File).unwrap();
        queue.update(&[], &["a".into()]).unwrap();
        assert_eq!(queue.remaining().unwrap(), 1);
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let expected = Unfinished {
            scan: "scan-1".into(),
            scope: "scope".into(),
        };
        assert_eq!(queue.unfinished().unwrap(), Some(expected));
        assert_eq!(paths(queue.take(9, Tier::File).unwrap()), ["b"]);
        queue.clear().unwrap();
        assert_eq!(queue.unfinished().unwrap(), None);
        assert_eq!(queue.remaining().unwrap(), 0);
    }
}
