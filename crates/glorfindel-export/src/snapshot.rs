//! A consistent copy of the live database, in a private temporary folder.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};

use crate::{Error, check_name};

/// The snapshot and its checksum file. Both are removed on drop.
#[derive(Debug)]
pub struct Snapshot {
    dir: PathBuf,
    /// The copied database.
    pub database: PathBuf,
    /// `<digest>  <name>` in `sha256sum` format.
    pub checksum: PathBuf,
    /// Lower-case hex digest of [`Snapshot::database`].
    pub sha256: String,
    /// Size in bytes.
    pub bytes: u64,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Lower-case hex SHA-256 of everything a reader yields.
pub(crate) fn digest(from: &mut dyn Read) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hash.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Copy `database` with `VACUUM INTO`, which is safe while others write.
pub fn snapshot(database: &Path, name: &str) -> Result<Snapshot, Error> {
    check_name(name)?;
    // Read-only, so a mistyped path fails instead of creating an empty database.
    let conn = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let dir = snapshot_dir()?;
    let mut snap = Snapshot {
        database: dir.join(name),
        checksum: dir.join(format!("{name}.sha256")),
        dir,
        sha256: String::new(),
        bytes: 0,
    };
    let target = snap
        .database
        .to_str()
        .ok_or(Error::Invalid("temporary folder path"))?;
    conn.execute("VACUUM INTO ?1", [target])?;
    snap.sha256 = digest(&mut File::open(&snap.database)?)?;
    snap.bytes = std::fs::metadata(&snap.database)?.len();
    std::fs::write(&snap.checksum, format!("{}  {name}\n", snap.sha256))?;
    Ok(snap)
}

pub(crate) fn snapshot_dir() -> io::Result<PathBuf> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "glorfindel-export-{}-{}-{nanos}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&dir)?;
    Ok(dir)
}

/// `glorfindel-YYYYMMDDTHHMMSSZ.db` for the given moment.
pub fn default_name(at: SystemTime) -> String {
    let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil-from-days, for dates after 1970.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "glorfindel-{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z.db",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn database(dir: &Path) -> PathBuf {
        let db = dir.join("live.db");
        Connection::open(&db)
            .unwrap()
            .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(x); INSERT INTO t VALUES (7);")
            .unwrap();
        db
    }

    #[test]
    fn snapshot_holds_committed_rows_and_not_uncommitted_ones() {
        let dir = tempfile::tempdir().unwrap();
        let db = database(dir.path());
        let writer = Connection::open(&db).unwrap();
        writer
            .execute_batch("BEGIN; INSERT INTO t VALUES (8);")
            .unwrap();
        let snap = snapshot(&db, "s.db").unwrap();
        let copy = Connection::open(&snap.database).unwrap();
        let sum: i64 = copy
            .query_row("SELECT sum(x) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sum, 7);
    }

    #[test]
    fn checksum_file_matches_and_everything_is_cleaned_up() {
        let dir = tempfile::tempdir().unwrap();
        let snap = snapshot(&database(dir.path()), "s.db").unwrap();
        let actual = digest(&mut File::open(&snap.database).unwrap()).unwrap();
        let line = std::fs::read_to_string(&snap.checksum).unwrap();
        assert_eq!(line, format!("{actual}  s.db\n"));
        assert!(snap.bytes > 0);
        let folder = snap.dir.clone();
        drop(snap);
        assert!(!folder.exists());
    }

    #[test]
    fn a_missing_database_is_an_error_and_is_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.db");
        assert!(matches!(snapshot(&missing, "s.db"), Err(Error::Db(_))));
        assert!(!missing.exists());
    }

    #[test]
    fn default_names_are_utc_timestamps() {
        for (secs, expected) in [
            (0, "19700101T000000Z"),
            (951_782_400, "20000229T000000Z"),
            (1_798_718_399, "20261231T115959Z"),
        ] {
            let name = default_name(UNIX_EPOCH + Duration::from_secs(secs));
            assert_eq!(name, format!("glorfindel-{expected}.db"));
        }
    }
}
