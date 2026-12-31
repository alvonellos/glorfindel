//! Ticks that survive a restart.
//!
//! 2026-12-31 Claude (for alvonellos): a ticked file is written to the quarantine
//! crate's `remediation` table, so the step that later moves files reads the
//! same rows. Ticking never moves or deletes anything by itself.

use std::collections::HashSet;
use std::path::Path;

use glorfindel_quarantine::{Finding, Store, Verdict as Judged};
use rusqlite::{Connection, params};

use crate::model::{FileRecord, Triage, Verdict};

/// Where ticks are kept.
pub trait Ticks {
    /// True if this file is marked for quarantine.
    fn marked(&self, file: &FileRecord) -> bool;
    /// Marks or unmarks a file. Returns the new state.
    fn toggle_file(&mut self, file: &FileRecord) -> Result<bool, String>;
    /// True if this to-do was marked done.
    fn done(&self, id: &str) -> bool;
    /// Marks or unmarks a to-do.
    fn toggle_done(&mut self, id: &str) -> Result<(), String>;
    /// Forgets the to-dos, for a new scan. File marks are kept.
    fn clear_done(&mut self) -> Result<(), String>;
}

/// Only malware and suspicious files can be marked.
fn markable(file: &FileRecord) -> Result<(), String> {
    match file.verdict {
        Verdict::Malicious | Verdict::Suspicious => Ok(()),
        _ => Err(format!(
            "Only dirty or suspicious files can be marked, not {}",
            file.verdict.triage().label()
        )),
    }
}

type Key = (String, String);

fn key(file: &FileRecord) -> Key {
    (file.path.clone(), file.sha256.to_ascii_lowercase())
}

/// Ticks that last as long as the program. Used with sample data.
#[derive(Debug, Default)]
pub struct MemoryTicks {
    files: HashSet<Key>,
    done: HashSet<String>,
}

impl Ticks for MemoryTicks {
    fn marked(&self, file: &FileRecord) -> bool {
        self.files.contains(&key(file))
    }
    fn toggle_file(&mut self, file: &FileRecord) -> Result<bool, String> {
        markable(file)?;
        let k = key(file);
        if self.files.remove(&k) {
            return Ok(false);
        }
        self.files.insert(k);
        Ok(true)
    }
    fn done(&self, id: &str) -> bool {
        self.done.contains(id)
    }
    fn toggle_done(&mut self, id: &str) -> Result<(), String> {
        if !self.done.remove(id) {
            self.done.insert(id.to_string());
        }
        Ok(())
    }
    fn clear_done(&mut self) -> Result<(), String> {
        self.done.clear();
        Ok(())
    }
}

/// Ticks in `remediation.sqlite`.
pub struct DbTicks {
    store: Store,
    conn: Connection,
    // What the database holds, so drawing a frame never queries it.
    seen: MemoryTicks,
}

fn explain(e: impl std::fmt::Display) -> String {
    format!("Could not save the tick: {e}")
}

impl DbTicks {
    /// Opens or creates the database.
    pub fn open(path: &Path) -> Result<Self, String> {
        let store = Store::open(path).map_err(explain)?;
        let conn = Connection::open(path).map_err(explain)?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS ui_done (id TEXT PRIMARY KEY);")
            .map_err(explain)?;
        let mut seen = MemoryTicks::default();
        for item in store
            .list()
            .map_err(explain)?
            .into_iter()
            .filter(|i| i.selected)
        {
            seen.files
                .insert((item.path.to_string_lossy().into_owned(), item.sha256));
        }
        {
            let mut query = conn.prepare("SELECT id FROM ui_done").map_err(explain)?;
            for id in query
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(explain)?
            {
                seen.done.insert(id.map_err(explain)?);
            }
        }
        Ok(DbTicks { store, conn, seen })
    }
}

impl Ticks for DbTicks {
    fn marked(&self, file: &FileRecord) -> bool {
        self.seen.marked(file)
    }

    fn toggle_file(&mut self, file: &FileRecord) -> Result<bool, String> {
        markable(file)?;
        let mark = !self.seen.marked(file);
        let judged = if file.verdict.triage() == Triage::Dirty {
            Judged::Bad
        } else {
            Judged::Suspicious
        };
        let finding = Finding::new(
            &file.path,
            &file.sha256,
            judged,
            &file.source,
            file.verdict.label(),
        );
        let id = self
            .store
            .flag(&finding)
            .map_err(explain)?
            .ok_or("This file cannot be marked")?;
        self.store.set_selected(id, mark).map_err(explain)?;
        // Memory follows only a successful write.
        self.seen.toggle_file(file)
    }

    fn done(&self, id: &str) -> bool {
        self.seen.done(id)
    }

    fn toggle_done(&mut self, id: &str) -> Result<(), String> {
        let sql = if self.seen.done(id) {
            "DELETE FROM ui_done WHERE id = ?1"
        } else {
            "INSERT OR IGNORE INTO ui_done (id) VALUES (?1)"
        };
        self.conn.execute(sql, params![id]).map_err(explain)?;
        self.seen.toggle_done(id)
    }

    fn clear_done(&mut self) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM ui_done", [])
            .map_err(explain)?;
        self.seen.clear_done()
    }
}
