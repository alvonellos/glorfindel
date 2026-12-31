//! The `remediation` table.
//!
//! 2026-12-31: paths are stored twice. `path` is readable text for search and
//! display. `path_raw` is lossless, because Windows names may hold unpaired
//! surrogates and Unix names any byte, and acting on a lossy name could hit
//! the wrong file.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::model::{Error, Finding, Item, State, Verdict};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS remediation (
  id          INTEGER PRIMARY KEY,
  path        TEXT    NOT NULL,
  path_raw    BLOB    NOT NULL,
  sha256      TEXT    NOT NULL,
  selected    INTEGER NOT NULL,
  state       TEXT    NOT NULL,
  source      TEXT    NOT NULL,
  reason      TEXT    NOT NULL,
  staged_raw  BLOB,
  vault_raw   BLOB,
  last_error  TEXT,
  flagged_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  decided     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS rule (
  one         INTEGER PRIMARY KEY CHECK (one = 1),
  tick_from   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS remediation_file ON remediation (path_raw, sha256);";

/// The case for ticking a box: the rule found enough doubt, or a source called
/// the file malware. 0 is no case at all.
const DOUBT: i64 = 1;
const BAD: i64 = 2;

const COLUMNS: &str =
    "id, path_raw, sha256, selected, state, source, reason, staged_raw, vault_raw, last_error";

/// Owner of the `remediation` table.
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Use an existing connection (the core database) and create the table.
    pub fn new(conn: Connection) -> Result<Self, Error> {
        conn.execute_batch(SCHEMA)?;
        // Lists made before this column existed. Whether a box was unticked by a
        // person is not known there, so files already called bad are left alone.
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        if !tx.column_exists(None, "remediation", "decided")? {
            tx.execute_batch(
                "ALTER TABLE remediation ADD COLUMN decided INTEGER NOT NULL DEFAULT 0;
                 UPDATE remediation SET decided = 2 WHERE reason LIKE 'bad:%';",
            )?;
        }
        tx.commit()?;
        Ok(Self { conn })
    }

    /// Open or create a database file.
    pub fn open(path: &Path) -> Result<Self, Error> {
        Self::new(Connection::open(path)?)
    }

    /// Private database for tests.
    pub fn open_in_memory() -> Result<Self, Error> {
        Self::new(Connection::open_in_memory()?)
    }

    /// The lowest score that ticks a file by itself, or `None` while the rule is
    /// off, as it is until someone turns it on.
    pub fn rule(&self) -> Result<Option<u8>, Error> {
        Ok(self
            .conn
            .query_row("SELECT tick_from FROM rule", [], |r| r.get(0))
            .optional()?)
    }

    /// Set the rule, or turn it off. Ticks that it already made stay.
    pub fn set_rule(&self, tick_from: Option<u8>) -> Result<(), Error> {
        match tick_from {
            Some(score) => self.conn.execute(
                "INSERT OR REPLACE INTO rule (one, tick_from) VALUES (1, ?1)",
                [score],
            )?,
            None => self.conn.execute("DELETE FROM rule", [])?,
        };
        Ok(())
    }

    /// Record a verdict and return the row id if the file is listed.
    ///
    /// * `Bad` ticks the box. A box the user unticked stays unticked, unless a
    ///   `Suspicious` file is judged `Bad` for the first time.
    /// * `Suspicious` also ticks the box if the file's score reaches the rule's.
    ///   Unticking such a file is a decision and holds, whenever it was made.
    /// * `Good` and `Unknown` change nothing. One source saying "clean" must not
    ///   be able to hide what another source called bad.
    /// * A file that reappears where one was quarantined or purged gets a new,
    ///   ticked row. The old row keeps its vault copy.
    /// * A file the user restored comes back into the list unticked.
    pub fn flag(&self, f: &Finding) -> Result<Option<i64>, Error> {
        if f.sha256.len() != 64 || !f.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::BadDigest(f.sha256.clone()));
        }
        // 2026-12-31 Claude: `level` says how strong the case for a tick is. A
        // person's choice is stored with the level it was made at, and only a
        // stronger case may tick the box again.
        let (level, label) = match f.verdict {
            Verdict::Bad => (BAD, "bad"),
            Verdict::Suspicious if self.rule_applies(f)? => (DOUBT, "rule"),
            Verdict::Suspicious => (0, "suspicious"),
            Verdict::Good | Verdict::Unknown => return Ok(None),
        };
        let selected = level > 0;
        let raw = encode_path(&f.path);
        let reason = match f.score {
            Some(score) => format!("{label}: {} (score {score})", f.reason),
            None => format!("{label}: {}", f.reason),
        };
        // Immediate: two scanners must not both insert a row for one file.
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let latest: Option<(i64, String)> = tx
            .query_row(
                "SELECT id, state FROM remediation WHERE path_raw = ?1 AND sha256 = ?2
                 ORDER BY id DESC LIMIT 1",
                params![raw, f.sha256],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let id = match latest {
            Some((id, state)) if state == "restored" => {
                tx.execute(
                    "UPDATE remediation SET state = 'flagged', selected = 0, decided = 2, source = ?2,
                     reason = ?3, updated_at = ?4 WHERE id = ?1",
                    params![
                        id,
                        f.source,
                        format!("bad: restored earlier; {}", f.reason),
                        now()
                    ],
                )?;
                id
            }
            Some((id, state)) if state == "flagged" || state == "in_progress" => {
                tx.execute(
                    // One doubtful source must not replace the evidence of a bad one,
                    // but the same or a stronger case brings it up to date.
                    "UPDATE remediation SET
                       selected = CASE WHEN ?2 > decided THEN 1 ELSE selected END,
                       source = CASE WHEN reason LIKE 'bad:%' AND ?2 < 2
                         THEN source ELSE ?3 END,
                       reason = CASE WHEN reason LIKE 'bad: restored earlier%'
                           OR (reason LIKE 'bad:%' AND ?2 < 2)
                         THEN reason ELSE ?4 END,
                       updated_at = ?5
                     WHERE id = ?1",
                    params![id, level, f.source, reason, now()],
                )?;
                id
            }
            // Quarantined or purged, and nothing is there now: an old verdict
            // being replayed, not a new file.
            Some((id, _)) if std::fs::symlink_metadata(&f.path).is_err() => id,
            _ => {
                tx.execute(
                    "INSERT INTO remediation
                       (path, path_raw, sha256, selected, state, source, reason,
                        flagged_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, 'flagged', ?5, ?6, ?7, ?7)",
                    params![
                        f.path.to_string_lossy(),
                        raw,
                        f.sha256,
                        selected,
                        f.source,
                        reason,
                        now()
                    ],
                )?;
                tx.last_insert_rowid()
            }
        };
        tx.commit()?;
        Ok(Some(id))
    }

    fn rule_applies(&self, f: &Finding) -> Result<bool, Error> {
        let rule = self.rule()?;
        Ok(rule.zip(f.score).is_some_and(|(from, score)| score >= from))
    }

    /// Tick or untick the box.
    pub fn set_selected(&self, id: i64, selected: bool) -> Result<(), Error> {
        let n = self.conn.execute(
            // Ticking a restored file again makes it eligible for quarantine.
            "UPDATE remediation SET selected = ?2, updated_at = ?3,
             decided = CASE WHEN reason LIKE 'bad:%' THEN 2 ELSE 1 END,
             state = CASE WHEN ?2 AND state = 'restored' THEN 'flagged' ELSE state END
             WHERE id = ?1",
            params![id, selected, now()],
        )?;
        if n == 0 {
            return Err(Error::NotFound(id));
        }
        Ok(())
    }

    /// Fetch one row.
    pub fn get(&self, id: i64) -> Result<Item, Error> {
        let sql = format!("SELECT {COLUMNS} FROM remediation WHERE id = ?1");
        self.conn
            .query_row(&sql, [id], item)
            .optional()?
            .ok_or(Error::NotFound(id))
    }

    /// Every row, oldest first.
    pub fn list(&self) -> Result<Vec<Item>, Error> {
        let sql = format!("SELECT {COLUMNS} FROM remediation ORDER BY id");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], item)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Rows that are ticked and still waiting: what a confirm dialog shows.
    pub fn pending(&self) -> Result<Vec<Item>, Error> {
        let mut all = self.list()?;
        all.retain(|i| i.selected && i.state == State::Flagged);
        Ok(all)
    }

    pub(crate) fn begin(&self, id: i64, staged: &Path, vault: &Path) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE remediation SET state = 'in_progress', staged_raw = ?2, vault_raw = ?3,
             last_error = NULL, updated_at = ?4 WHERE id = ?1",
            params![id, encode_path(staged), encode_path(vault), now()],
        )?;
        Ok(())
    }

    /// Move to `state`. Unfinished-move paths are cleared; the vault path is
    /// kept only while the file is actually in the vault.
    pub(crate) fn finish(&self, id: i64, state: State, error: Option<&str>) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE remediation SET state = ?2, last_error = ?3, staged_raw = NULL,
             vault_raw = CASE WHEN ?2 = 'quarantined' THEN vault_raw ELSE NULL END,
             selected = CASE WHEN ?2 IN ('restored', 'purged') THEN 0 ELSE selected END,
             updated_at = ?4 WHERE id = ?1",
            params![id, state.as_str(), error, now()],
        )?;
        Ok(())
    }
}

fn item(r: &Row<'_>) -> rusqlite::Result<Item> {
    let state: String = r.get(4)?;
    let state = State::parse(&state).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(4, state.clone(), rusqlite::types::Type::Text)
    })?;
    let opt = |i: usize| -> rusqlite::Result<Option<PathBuf>> {
        Ok(r.get::<_, Option<Vec<u8>>>(i)?.map(|b| decode_path(&b)))
    };
    Ok(Item {
        id: r.get(0)?,
        path: decode_path(&r.get::<_, Vec<u8>>(1)?),
        sha256: r.get(2)?,
        selected: r.get(3)?,
        state,
        source: r.get(5)?,
        reason: r.get(6)?,
        staged_path: opt(7)?,
        vault_path: opt(8)?,
        last_error: r.get(9)?,
    })
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(unix)]
pub(crate) fn encode_path(p: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    p.as_os_str().as_bytes().to_vec()
}

#[cfg(unix)]
pub(crate) fn decode_path(b: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(b))
}

#[cfg(windows)]
pub(crate) fn encode_path(p: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[cfg(windows)]
pub(crate) fn decode_path(b: &[u8]) -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    let wide: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    std::ffi::OsString::from_wide(&wide).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    fn finding(path: &str, v: Verdict) -> Finding {
        Finding::new(path, digest('a'), v, "src", "why")
    }

    #[test]
    fn bad_is_ticked_suspicious_is_not() {
        let s = Store::open_in_memory().unwrap();
        let bad = s.flag(&finding("/x/bad", Verdict::Bad)).unwrap().unwrap();
        let sus = s
            .flag(&finding("/x/sus", Verdict::Suspicious))
            .unwrap()
            .unwrap();
        assert!(s.get(bad).unwrap().selected);
        assert!(!s.get(sus).unwrap().selected);
        assert_eq!(s.pending().unwrap().len(), 1);
    }

    #[test]
    fn unknown_and_good_create_no_rows() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.flag(&finding("/x", Verdict::Unknown)).unwrap().is_none());
        assert!(s.flag(&finding("/x", Verdict::Good)).unwrap().is_none());
        assert!(s.list().unwrap().is_empty());
    }

    #[test]
    fn rescanning_keeps_the_users_untick() {
        let s = Store::open_in_memory().unwrap();
        let id = s.flag(&finding("/x", Verdict::Bad)).unwrap().unwrap();
        s.set_selected(id, false).unwrap();
        assert_eq!(s.flag(&finding("/x", Verdict::Bad)).unwrap(), Some(id));
        assert!(!s.get(id).unwrap().selected);
    }

    #[test]
    fn suspicious_upgraded_to_bad_is_ticked_once() {
        let s = Store::open_in_memory().unwrap();
        let id = s
            .flag(&finding("/x", Verdict::Suspicious))
            .unwrap()
            .unwrap();
        s.flag(&finding("/x", Verdict::Bad)).unwrap();
        assert!(s.get(id).unwrap().selected);
        s.set_selected(id, false).unwrap();
        s.flag(&finding("/x", Verdict::Bad)).unwrap();
        assert!(!s.get(id).unwrap().selected);
    }

    fn doubt(score: u8) -> Finding {
        finding("/x", Verdict::Suspicious).with_score(score)
    }

    #[test]
    fn the_rule_is_off_until_someone_sets_it() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.rule().unwrap(), None);
        let id = s.flag(&doubt(100)).unwrap().unwrap();
        assert!(!s.get(id).unwrap().selected);
        assert_eq!(s.get(id).unwrap().reason, "suspicious: why (score 100)");
        s.set_rule(Some(40)).unwrap();
        s.set_rule(Some(50)).unwrap();
        assert_eq!(s.rule().unwrap(), Some(50));
        s.set_rule(None).unwrap();
        s.set_rule(None).unwrap();
        assert_eq!(s.rule().unwrap(), None);
    }

    #[test]
    fn the_rule_ticks_from_its_score_upwards() {
        for (score, ticked) in [(49, false), (50, true), (51, true)] {
            let s = Store::open_in_memory().unwrap();
            s.set_rule(Some(50)).unwrap();
            let id = s.flag(&doubt(score)).unwrap().unwrap();
            assert_eq!(s.get(id).unwrap().selected, ticked, "{score}");
        }
        let s = Store::open_in_memory().unwrap();
        s.set_rule(Some(1)).unwrap();
        let id = s.flag(&finding("/x", Verdict::Suspicious)).unwrap();
        assert!(!s.get(id.unwrap()).unwrap().selected, "no score, no tick");
        assert!(s.flag(&finding("/y", Verdict::Good)).unwrap().is_none());
    }

    #[test]
    fn the_rule_also_reaches_files_already_listed() {
        let s = Store::open_in_memory().unwrap();
        let id = s.flag(&doubt(60)).unwrap().unwrap();
        s.set_rule(Some(50)).unwrap();
        assert_eq!(s.flag(&doubt(60)).unwrap(), Some(id));
        assert!(s.get(id).unwrap().selected);
        assert_eq!(s.get(id).unwrap().reason, "rule: why (score 60)");
    }

    #[test]
    fn unticking_overrules_the_rule_but_not_a_new_bad_verdict() {
        let s = Store::open_in_memory().unwrap();
        s.set_rule(Some(50)).unwrap();
        let id = s.flag(&doubt(60)).unwrap().unwrap();
        s.set_selected(id, false).unwrap();
        // Neither another look nor switching the rule off and on brings it back.
        s.flag(&doubt(60)).unwrap();
        s.set_rule(None).unwrap();
        s.flag(&doubt(60)).unwrap();
        s.set_rule(Some(10)).unwrap();
        s.flag(&doubt(99)).unwrap();
        assert!(!s.get(id).unwrap().selected);
        // A source now calls it malware, which the person did not know.
        s.flag(&finding("/x", Verdict::Bad)).unwrap();
        assert!(s.get(id).unwrap().selected);
        s.set_selected(id, false).unwrap();
        s.flag(&finding("/x", Verdict::Bad)).unwrap();
        s.flag(&doubt(99)).unwrap();
        assert!(!s.get(id).unwrap().selected);
    }

    #[test]
    fn a_choice_made_before_the_rule_holds_too() {
        let s = Store::open_in_memory().unwrap();
        let id = s.flag(&doubt(60)).unwrap().unwrap();
        s.set_selected(id, true).unwrap();
        s.set_selected(id, false).unwrap();
        s.set_rule(Some(50)).unwrap();
        s.flag(&doubt(60)).unwrap();
        assert!(!s.get(id).unwrap().selected);
    }

    #[test]
    fn the_evidence_is_kept_up_to_date_but_never_watered_down() {
        let s = Store::open_in_memory().unwrap();
        s.set_rule(Some(50)).unwrap();
        let id = s.flag(&doubt(50)).unwrap().unwrap();
        s.flag(&doubt(75)).unwrap();
        assert_eq!(s.get(id).unwrap().reason, "rule: why (score 75)");
        let bad = |score| finding("/x", Verdict::Bad).with_score(score);
        s.flag(&bad(85)).unwrap();
        s.flag(&bad(95)).unwrap();
        let mut other = doubt(99);
        other.source = "other".into();
        s.flag(&other).unwrap();
        let item = s.get(id).unwrap();
        assert_eq!(item.reason, "bad: why (score 95)");
        assert_eq!(item.source, "src");
    }

    #[test]
    fn a_list_from_before_the_rule_keeps_its_choices() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("g.db");
        let s = Store::open(&db).unwrap();
        let id = s.flag(&finding("/x", Verdict::Bad)).unwrap().unwrap();
        s.set_selected(id, false).unwrap();
        s.conn
            .execute_batch("ALTER TABLE remediation DROP COLUMN decided")
            .unwrap();
        drop(s);
        for _ in 0..2 {
            let s = Store::open(&db).unwrap();
            s.flag(&finding("/x", Verdict::Bad)).unwrap();
            assert!(!s.get(id).unwrap().selected);
        }
    }

    #[test]
    fn the_rule_leaves_a_restored_file_unticked() {
        let s = Store::open_in_memory().unwrap();
        let id = s.flag(&doubt(60)).unwrap().unwrap();
        s.finish(id, State::Restored, None).unwrap();
        s.set_rule(Some(50)).unwrap();
        assert_eq!(s.flag(&doubt(60)).unwrap(), Some(id));
        assert!(!s.get(id).unwrap().selected);
    }

    #[test]
    fn good_changes_nothing() {
        let s = Store::open_in_memory().unwrap();
        s.flag(&finding("/a", Verdict::Bad)).unwrap();
        s.flag(&finding("/b", Verdict::Bad)).unwrap();
        s.flag(&finding("/a", Verdict::Good)).unwrap();
        assert_eq!(s.pending().unwrap().len(), 2);
    }

    #[test]
    fn digest_must_be_hex_sha256() {
        let s = Store::open_in_memory().unwrap();
        for bad in ["", "abc", &digest('z')] {
            let f = Finding::new("/x", bad, Verdict::Bad, "s", "r");
            assert!(matches!(s.flag(&f), Err(Error::BadDigest(_))), "{bad}");
        }
    }

    #[test]
    fn missing_rows_are_reported() {
        let s = Store::open_in_memory().unwrap();
        assert!(matches!(s.get(7), Err(Error::NotFound(7))));
        assert!(matches!(s.set_selected(7, true), Err(Error::NotFound(7))));
    }

    #[test]
    fn rows_survive_reopening_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("g.db");
        Store::open(&db)
            .unwrap()
            .flag(&finding("/x", Verdict::Bad))
            .unwrap();
        assert_eq!(Store::open(&db).unwrap().pending().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_paths_round_trip() {
        use std::os::unix::ffi::OsStrExt;
        let p = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff\xfe.bin"));
        assert_eq!(decode_path(&encode_path(&p)), p);
        let s = Store::open_in_memory().unwrap();
        let f = Finding::new(&p, digest('b'), Verdict::Bad, "s", "r");
        let id = s.flag(&f).unwrap().unwrap();
        assert_eq!(s.get(id).unwrap().path, p);
    }

    #[test]
    fn state_names_round_trip() {
        for s in [
            State::Flagged,
            State::InProgress,
            State::Quarantined,
            State::Restored,
            State::Purged,
        ] {
            assert_eq!(State::parse(s.as_str()), Some(s));
        }
        assert_eq!(State::parse("nope"), None);
    }
}
