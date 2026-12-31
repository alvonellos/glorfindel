//! The search index: a SQLite copy of what the ledger says.
//!
//! The index holds nothing the ledger doesn't. It remembers how much of the
//! ledger it has seen, so it can catch up after a crash and can notice when
//! records have been cut off the ledger.
//!
//! NOTE(2026-12-31, Claude): contents and files are separate tables, because
//! many files have the same contents and a verdict belongs to contents. The
//! `content` table is the equivalency database the owner asked for: any one of
//! SHA-256, SHA-1, MD5, SSDEEP or the fast hash finds all the others. Hashes are
//! stored as bytes, which takes half the space of text.

use crate::error::{Error, Result};
use crate::hashing::{Digests, hex, ssdeep, unhex};
use crate::ledger::{Entry, Event, Head, SkipReason};
use crate::merkle;
use crate::meta::{FileMeta, Millis, now};
use crate::priority::{Tier, recency};
use crate::verdict::{Opinion, State};
use crate::{filetype, paths};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::path::Path;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS head (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        count INTEGER NOT NULL,
        hash BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS content (
        id INTEGER PRIMARY KEY,
        sha256 BLOB NOT NULL UNIQUE,
        sha1 BLOB NOT NULL,
        md5 BLOB NOT NULL,
        ssdeep TEXT,
        ssdeep_block INTEGER,
        fast BLOB NOT NULL,
        size INTEGER NOT NULL,
        mime TEXT NOT NULL,
        secret INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS content_sha1 ON content (sha1);
    CREATE INDEX IF NOT EXISTS content_md5 ON content (md5);
    CREATE INDEX IF NOT EXISTS content_fast ON content (fast);
    CREATE INDEX IF NOT EXISTS content_ssdeep ON content (ssdeep_block);
    CREATE TABLE IF NOT EXISTS file (
        id INTEGER PRIMARY KEY,
        path TEXT NOT NULL UNIQUE,
        content INTEGER REFERENCES content (id),
        problem TEXT,
        meta TEXT,
        tier INTEGER,
        recency INTEGER NOT NULL DEFAULT 0,
        program INTEGER NOT NULL DEFAULT 0,
        recorded INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS file_content ON file (content);
    CREATE INDEX IF NOT EXISTS file_program ON file (tier, recency DESC) WHERE program = 1;
    CREATE VIRTUAL TABLE IF NOT EXISTS file_text USING fts5 (
        path, content = 'file', content_rowid = 'id', tokenize = 'trigram'
    );
    CREATE TRIGGER IF NOT EXISTS file_added AFTER INSERT ON file BEGIN
        INSERT INTO file_text (rowid, path) VALUES (new.id, new.path);
    END;
    CREATE TRIGGER IF NOT EXISTS file_removed AFTER DELETE ON file BEGIN
        INSERT INTO file_text (file_text, rowid, path) VALUES ('delete', old.id, old.path);
    END;
    CREATE TABLE IF NOT EXISTS verdict (
        sha256 BLOB NOT NULL,
        source TEXT NOT NULL,
        state TEXT NOT NULL,
        detail TEXT NOT NULL,
        license TEXT NOT NULL,
        checked INTEGER NOT NULL,
        PRIMARY KEY (sha256, source)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS verdict_state ON verdict (state);
    CREATE TABLE IF NOT EXISTS request (source TEXT NOT NULL, sent INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS request_time ON request (source, sent);
    CREATE TABLE IF NOT EXISTS scan (
        id TEXT PRIMARY KEY,
        started INTEGER NOT NULL,
        finished INTEGER,
        files INTEGER,
        merkle_root TEXT
    );
";

/// Everything known about one path.
#[derive(Clone, Debug, PartialEq)]
pub struct FileRecord {
    /// Encoded path.
    pub path: String,
    /// Hashes and type, or `None` if the file could not be read.
    pub content: Option<ContentRecord>,
    /// Why it could not be read.
    pub problem: Option<SkipReason>,
    /// Size, dates and identity when it was read.
    pub meta: Option<FileMeta>,
    /// Why it was scanned when it was.
    pub tier: Option<Tier>,
    /// When the ledger recorded this.
    pub recorded: Millis,
}

/// One row of the equivalency table: every hash of the same contents.
#[derive(Clone, Debug, PartialEq)]
pub struct ContentRecord {
    /// Full hashes.
    pub digests: Digests,
    /// Fast partial hash.
    pub fast: String,
    /// Size in bytes.
    pub size: u64,
    /// Type detected from the contents.
    pub mime: String,
    /// Seems to hold a password or key, so it is left out of outside lookups.
    pub secret: bool,
}

/// The most recent finished scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanRecord {
    /// Identifier.
    pub id: String,
    /// When it began.
    pub started: Millis,
    /// When it ended.
    pub finished: Millis,
    /// Files on record at that point.
    pub files: u64,
    /// Merkle root over all of them.
    pub merkle_root: String,
}

/// Totals for the status screen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    /// Files on record.
    pub files: u64,
    /// Files that could not be read.
    pub unreadable: u64,
    /// Different contents among them.
    pub contents: u64,
}

/// The open index.
pub struct Index {
    db: Connection,
}

const FILE_COLUMNS: &str = "f.path, f.problem, f.meta, f.tier, f.recorded,
    c.sha256, c.sha1, c.md5, c.ssdeep, c.fast, c.size, c.mime, c.secret";

impl Index {
    /// Open or create the index.
    pub fn open(path: &Path) -> Result<Self> {
        Self::prepare(Connection::open(path)?)
    }

    fn prepare(db: Connection) -> Result<Self> {
        // Losing the last moments of the index in a power cut is harmless,
        // because the ledger replays them.
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        db.execute_batch(SCHEMA)?;
        Ok(Self { db })
    }

    /// The part of the ledger already included, or `None` for a new index.
    pub fn head(&self) -> Result<Option<Head>> {
        let row = self
            .db
            .query_row("SELECT count, hash FROM head", [], |row| {
                Ok(Head {
                    count: row.get(0)?,
                    hash: row.get(1)?,
                })
            })
            .optional()?;
        Ok(row)
    }

    /// Include more of the ledger, all or nothing.
    pub fn apply(&mut self, entries: &[(Head, Entry)]) -> Result<()> {
        let (Some((first, _)), Some((head, _))) = (entries.first(), entries.last()) else {
            return Ok(());
        };
        let known = self.head()?.map_or(0, |h| h.count);
        if first.count != known + 1 {
            return Err(Error::LedgerRolledBack {
                reason: format!("record {} does not follow record {known}", first.count),
            });
        }
        let tx = self.db.transaction()?;
        for (_, entry) in entries {
            apply_one(&tx, entry)?;
        }
        tx.execute(
            "INSERT INTO head VALUES (1, ?1, ?2)
             ON CONFLICT (one) DO UPDATE SET count = excluded.count, hash = excluded.hash",
            params![head.count, head.hash],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Look up one path.
    pub fn file(&self, path: &str) -> Result<Option<FileRecord>> {
        let sql = format!(
            "SELECT {FILE_COLUMNS} FROM file f LEFT JOIN content c ON c.id = f.content
             WHERE f.path = ?1"
        );
        Ok(self
            .db
            .prepare_cached(&sql)?
            .query_row([path], file_row)
            .optional()?)
    }

    /// Every file whose contents have this SHA-256, SHA-1, MD5 or fast hash.
    pub fn by_hash(&self, hash: &str) -> Result<Vec<FileRecord>> {
        let Some(bytes) = unhex(hash) else {
            return Ok(Vec::new());
        };
        let column = match bytes.len() {
            16 => "c.md5 = ?1",
            20 => "c.sha1 = ?1",
            32 => "(c.sha256 = ?1 OR c.fast = ?1)",
            _ => return Ok(Vec::new()),
        };
        let sql = format!(
            "SELECT {FILE_COLUMNS} FROM content c JOIN file f ON f.content = c.id
             WHERE {column} ORDER BY f.path"
        );
        let mut statement = self.db.prepare_cached(&sql)?;
        let rows = statement.query_map([bytes], file_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Files whose path contains the text, ignoring upper and lower case.
    pub fn search(&self, text: &str, limit: usize) -> Result<Vec<FileRecord>> {
        // The trigram index needs three characters. Shorter text means looking
        // at every path, which is still quick enough to be useful.
        let (filter, value) = if text.chars().count() >= 3 {
            let quoted = format!("\"{}\"", text.replace('"', "\"\""));
            (
                "f.id IN (SELECT rowid FROM file_text WHERE file_text MATCH ?1)",
                quoted,
            )
        } else {
            ("instr(lower(f.path), lower(?1)) > 0", text.to_owned())
        };
        let sql = format!(
            "SELECT {FILE_COLUMNS} FROM file f LEFT JOIN content c ON c.id = f.content
             WHERE {filter} ORDER BY f.path LIMIT ?2"
        );
        let mut statement = self.db.prepare_cached(&sql)?;
        let rows = statement.query_map(params![value, limit as i64], file_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Contents similar to an SSDEEP hash, best match first, with their scores.
    ///
    /// Only hashes with a neighbouring block size can be compared at all, so
    /// the block size narrows the search.
    pub fn similar(&self, hash: &str, at_least: u32) -> Result<Vec<(u32, ContentRecord)>> {
        let Some((block, _, _)) = ssdeep::parse(hash) else {
            return Ok(Vec::new());
        };
        let half = if block % 2 == 0 { block / 2 } else { block };
        let mut statement = self.db.prepare_cached(
            "SELECT sha256, sha1, md5, ssdeep, fast, size, mime, secret FROM content
             WHERE ssdeep_block IN (?1, ?2, ?3)",
        )?;
        let mut found = Vec::new();
        let mut rows = statement.query(params![half, block, block * 2])?;
        while let Some(row) = rows.next()? {
            let content = content_row(row, 0)?;
            let theirs = content.digests.ssdeep.as_deref().unwrap_or_default();
            let score = ssdeep::compare(hash, theirs);
            if score >= at_least.max(1) {
                found.push((score, content));
            }
        }
        found.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.digests.sha256.cmp(&b.1.digests.sha256))
        });
        Ok(found)
    }

    /// The files to ask one outside source about, most urgent first.
    /// Contents the source has never been asked about come first. After them come
    /// those whose answer has grown old (see [`State::lasts`]).
    ///
    /// Only programs and scripts qualify, each content is listed once under its
    /// most urgent location, and contents that seem to hold a secret are left
    /// out. The second list holds the ones left out for that reason, so that
    /// nobody mistakes them for checked files.
    pub fn lookup_candidates(
        &self,
        source: &str,
        limit: usize,
    ) -> Result<(Vec<FileRecord>, Vec<FileRecord>)> {
        self.candidates_at(source, limit, now())
    }

    fn candidates_at(
        &self,
        source: &str,
        limit: usize,
        now: Millis,
    ) -> Result<(Vec<FileRecord>, Vec<FileRecord>)> {
        let mut lasts = String::new();
        for state in State::ALL {
            let name = serde_json::to_string(&state)?;
            lasts += &format!(" WHEN '{name}' THEN {}", state.lasts());
        }
        let list = |secret: bool| -> Result<Vec<FileRecord>> {
            let sql = format!(
                "SELECT {FILE_COLUMNS} FROM file f JOIN content c ON c.id = f.content
                 LEFT JOIN verdict v ON v.sha256 = c.sha256 AND v.source = ?3
                 WHERE f.program = 1 AND c.secret = ?1
                 AND (v.checked IS NULL OR ?4 - v.checked >= CASE v.state{lasts} ELSE 0 END)
                 AND NOT EXISTS (
                     SELECT 1 FROM file o WHERE o.content = f.content AND o.program = 1
                     AND (o.tier, -o.recency, o.id) < (f.tier, -f.recency, f.id))
                 ORDER BY v.checked IS NOT NULL, f.tier, f.recency DESC, f.id LIMIT ?2"
            );
            let mut statement = self.db.prepare_cached(&sql)?;
            let rows = statement.query_map(params![secret, limit as i64, source, now], file_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        };
        Ok((list(false)?, list(true)?))
    }

    /// Every source's opinion about some contents, by SHA-256.
    pub fn opinions(&self, sha256: &str) -> Result<Vec<Opinion>> {
        let mut statement = self.db.prepare_cached(
            "SELECT source, state, detail, license, checked FROM verdict
             WHERE sha256 = ?1 ORDER BY source",
        )?;
        let mut rows = statement.query([unhex(sha256).unwrap_or_default()])?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            found.push(Opinion {
                sha256: sha256.to_ascii_lowercase(),
                source: row.get(0)?,
                state: serde_json::from_str(&row.get::<_, String>(1)?)?,
                detail: row.get(2)?,
                license: row.get(3)?,
                checked: row.get(4)?,
            });
        }
        Ok(found)
    }

    /// Files that some source calls malicious or suspicious, malicious first and
    /// then most urgent first. One bad opinion is enough, whatever others say.
    pub fn detections(&self, limit: usize) -> Result<Vec<FileRecord>> {
        let sql = format!(
            "SELECT {FILE_COLUMNS} FROM file f JOIN content c ON c.id = f.content
             WHERE c.sha256 IN (SELECT sha256 FROM verdict WHERE state IN (?1, ?2))
             ORDER BY EXISTS (SELECT 1 FROM verdict v
                              WHERE v.sha256 = c.sha256 AND v.state = ?1) DESC,
                      f.tier, f.recency DESC, f.id LIMIT ?3"
        );
        let malicious = serde_json::to_string(&State::Malicious)?;
        let suspicious = serde_json::to_string(&State::Suspicious)?;
        let mut statement = self.db.prepare_cached(&sql)?;
        let rows = statement.query_map(params![malicious, suspicious, limit as i64], file_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// How many requests a source was sent since a moment, for rate limits.
    pub fn requests_since(&self, source: &str, since: Millis) -> Result<u64> {
        Ok(self
            .db
            .prepare_cached("SELECT count(*) FROM request WHERE source = ?1 AND sent >= ?2")?
            .query_row(params![source, since], |row| row.get(0))?)
    }

    /// Call `visit` with every recorded path, in order.
    pub fn each_path(&self, mut visit: impl FnMut(String) -> Result<()>) -> Result<()> {
        let mut statement = self.db.prepare("SELECT path FROM file ORDER BY path")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            visit(row.get(0)?)?;
        }
        Ok(())
    }

    /// Call `visit` with every recorded path that starts with `prefix`, in order,
    /// and its SHA-256. Unreadable files have none.
    pub fn each_file(
        &self,
        prefix: &str,
        mut visit: impl FnMut(&str, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        // Starting at the prefix lets SQLite use the path's own index, so that
        // one folder of a full disk is quick to go through.
        let mut statement = self.db.prepare(
            "SELECT f.path, c.sha256 FROM file f LEFT JOIN content c ON c.id = f.content
             WHERE f.path >= ?1 ORDER BY f.path",
        )?;
        let mut rows = statement.query([prefix])?;
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            if !path.starts_with(prefix) {
                break;
            }
            let sha256: Option<Vec<u8>> = row.get(1)?;
            visit(&path, sha256.as_deref())?;
        }
        Ok(())
    }

    /// The number of files and the Merkle root over every path and its SHA-256.
    /// Unreadable files are included as unreadable, so they can't vanish quietly.
    pub fn merkle_root(&self) -> Result<(u64, String)> {
        let mut statement = self.db.prepare(
            "SELECT f.path, c.sha256 FROM file f LEFT JOIN content c ON c.id = f.content
             ORDER BY f.path",
        )?;
        let mut tree = merkle::Builder::default();
        let mut count = 0;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            let sha256: Option<Vec<u8>> = row.get(1)?;
            tree.push(file_leaf(&path, sha256.as_deref()));
            count += 1;
        }
        Ok((count, hex(&tree.root())))
    }

    /// Totals for the status screen.
    pub fn totals(&self) -> Result<Totals> {
        Ok(self.db.query_row(
            "SELECT (SELECT count(*) FROM file),
                    (SELECT count(*) FROM file WHERE content IS NULL),
                    (SELECT count(*) FROM content)",
            [],
            |row| {
                Ok(Totals {
                    files: row.get(0)?,
                    unreadable: row.get(1)?,
                    contents: row.get(2)?,
                })
            },
        )?)
    }

    /// The most recent scan that finished.
    pub fn last_scan(&self) -> Result<Option<ScanRecord>> {
        Ok(self
            .db
            .query_row(
                "SELECT id, started, finished, files, merkle_root FROM scan
                 WHERE finished IS NOT NULL ORDER BY finished DESC, rowid DESC LIMIT 1",
                [],
                |row| {
                    Ok(ScanRecord {
                        id: row.get(0)?,
                        started: row.get(1)?,
                        finished: row.get(2)?,
                        files: row.get(3)?,
                        merkle_root: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }
}

/// The Merkle leaf for one file.
pub fn file_leaf(path: &str, sha256: Option<&[u8]>) -> merkle::Node {
    // The length comes first so that no path and hash can be shifted into
    // looking like a different path and hash.
    let mut data = (path.len() as u64).to_le_bytes().to_vec();
    data.extend(path.as_bytes());
    data.extend(sha256.unwrap_or_default());
    merkle::leaf(&data)
}

fn bytes(hash: &str) -> Result<Vec<u8>> {
    unhex(hash).ok_or_else(|| Error::LedgerCorrupt {
        seq: 0,
        reason: format!("{hash:?} is not a hash"),
    })
}

fn apply_one(db: &Connection, entry: &Entry) -> Result<()> {
    match &entry.event {
        Event::File {
            path,
            meta,
            fast,
            digests,
            mime,
            tier,
            secret,
        } => {
            let block = digests
                .ssdeep
                .as_deref()
                .and_then(ssdeep::parse)
                .map(|(block, _, _)| block);
            let sha256 = bytes(&digests.sha256)?;
            db.prepare_cached(
                "INSERT INTO content (sha256, sha1, md5, ssdeep, ssdeep_block, fast, size, mime, secret)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT (sha256) DO NOTHING",
            )?
            .execute(params![
                sha256,
                bytes(&digests.sha1)?,
                bytes(&digests.md5)?,
                digests.ssdeep,
                block,
                bytes(fast)?,
                meta.size,
                mime,
                secret
            ])?;
            db.prepare_cached(
                "INSERT INTO file (path, content, problem, meta, tier, recorded, recency, program)
                 VALUES (?1, (SELECT id FROM content WHERE sha256 = ?2), NULL, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (path) DO UPDATE SET content = excluded.content, problem = NULL,
                     meta = excluded.meta, tier = excluded.tier, recorded = excluded.recorded,
                     recency = excluded.recency, program = excluded.program",
            )?
            .execute(params![
                path,
                sha256,
                serde_json::to_string(meta)?,
                tier.number(),
                entry.time,
                recency(meta, entry.time),
                filetype::worth_looking_up(&paths::decode(path), mime)
            ])?;
        }
        // The old hashes are dropped here, since the file may have changed since.
        // The ledger still has them.
        Event::Skipped { path, reason } => {
            db.prepare_cached(
                "INSERT INTO file (path, problem, recorded) VALUES (?1, ?2, ?3)
                 ON CONFLICT (path) DO UPDATE SET content = NULL, problem = excluded.problem,
                     meta = NULL, tier = NULL, program = 0, recorded = excluded.recorded",
            )?
            .execute(params![path, serde_json::to_string(reason)?, entry.time])?;
        }
        Event::Gone { path } => {
            db.prepare_cached("DELETE FROM file WHERE path = ?1")?
                .execute([path])?;
        }
        Event::Priority { path, tier } => {
            db.prepare_cached("UPDATE file SET tier = ?2 WHERE path = ?1")?
                .execute(params![path, tier.number()])?;
        }
        Event::ScanStarted { scan, .. } => {
            db.execute(
                "INSERT INTO scan (id, started) VALUES (?1, ?2) ON CONFLICT (id) DO NOTHING",
                params![scan, entry.time],
            )?;
        }
        Event::ScanFinished {
            scan,
            files,
            merkle_root,
        } => {
            db.execute(
                "UPDATE scan SET finished = ?2, files = ?3, merkle_root = ?4 WHERE id = ?1",
                params![scan, entry.time, files, merkle_root],
            )?;
        }
        // An older answer arriving late, for example from another computer, never
        // replaces a newer one. No answer can be newer than its own record, or a
        // wrong clock would keep it in place for good.
        Event::Verdict(opinion) => {
            db.prepare_cached(
                "INSERT INTO verdict VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (sha256, source) DO UPDATE SET state = excluded.state,
                     detail = excluded.detail, license = excluded.license,
                     checked = excluded.checked
                 WHERE excluded.checked >= verdict.checked",
            )?
            .execute(params![
                bytes(&opinion.sha256)?,
                opinion.source,
                serde_json::to_string(&opinion.state)?,
                opinion.detail,
                opinion.license,
                opinion.checked.min(entry.time)
            ])?;
        }
        Event::Request { source, .. } => {
            db.prepare_cached("INSERT INTO request VALUES (?1, ?2)")?
                .execute(params![source, entry.time])?;
        }
        // Quarantine keeps its own database. The ledger is only its history.
        Event::Remediation { .. } | Event::Note { .. } => {}
    }
    Ok(())
}

fn from_json<T: serde::de::DeserializeOwned>(
    row: &Row<'_>,
    column: usize,
) -> rusqlite::Result<Option<T>> {
    let text: Option<String> = row.get(column)?;
    // Only this module writes the column. If the text is damaged, showing no
    // detail is better than hiding the file.
    Ok(text.and_then(|text| serde_json::from_str(&text).ok()))
}

fn content_row(row: &Row<'_>, first: usize) -> rusqlite::Result<ContentRecord> {
    let hash = |i: usize| row.get::<_, Vec<u8>>(first + i).map(|b| hex(&b));
    Ok(ContentRecord {
        digests: Digests {
            sha256: hash(0)?,
            sha1: hash(1)?,
            md5: hash(2)?,
            ssdeep: row.get(first + 3)?,
        },
        fast: hash(4)?,
        size: row.get(first + 5)?,
        mime: row.get(first + 6)?,
        secret: row.get(first + 7)?,
    })
}

fn file_row(row: &Row<'_>) -> rusqlite::Result<FileRecord> {
    let has_content = row.get::<_, Option<Vec<u8>>>(5)?.is_some();
    Ok(FileRecord {
        path: row.get(0)?,
        problem: from_json(row, 1)?,
        meta: from_json(row, 2)?,
        tier: row.get::<_, Option<i64>>(3)?.map(Tier::from_number),
        recorded: row.get(4)?,
        content: has_content.then(|| content_row(row, 5)).transpose()?,
    })
}

#[cfg(test)]
mod tests;
