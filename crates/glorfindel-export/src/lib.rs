//! Publish a consistent copy of the database somewhere else.
//!
//! 2026-12-31, Claude (for alvonellos). The live database is never copied: SQLite
//! writes a snapshot with `VACUUM INTO`, a `.sha256` file is made for it, and
//! both are uploaded under a `.partial` name, read back, checked and then
//! renamed. The checksum goes last, so its presence means the pair is complete.
//! An existing export is never replaced.
//!
//! * **SMB**: use [`Destination::Folder`] with a UNC path such as
//!   `\\nas\glorfindel` on Windows, or a mounted share elsewhere. The
//!   operating system handles the login.
//! * **SFTP**: the system `sftp` program with key authentication, so no
//!   password is ever handled.
//! * **FTPS**: built in. Plain FTP must be asked for explicitly.
//!
//! ```
//! use glorfindel_export::*;
//! # fn main() -> Result<(), Error> {
//! let dir = tempfile::tempdir()?;
//! let db = dir.path().join("live.db");
//! rusqlite::Connection::open(&db)?.execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (1);")?;
//!
//! let share = dir.path().join("share");
//! std::fs::create_dir(&share)?;
//! let receipt = export(&db, "backup.db", &Destination::Folder(share.clone()))?;
//! assert!(share.join("backup.db").exists());
//! assert_eq!(receipt.sha256.len(), 64);
//! # Ok(())
//! # }
//! ```

mod folder;
mod ftp;
mod secret;
mod sftp;
mod snapshot;

use std::path::{Path, PathBuf};

pub use ftp::{FtpTarget, Security};
pub use secret::{Keychain, MemorySecrets, SecretStore};
pub use sftp::SftpTarget;
pub use snapshot::{Snapshot, default_name, snapshot};

/// What can go wrong. Messages never contain passwords.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// SQLite failure while taking the snapshot.
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    /// Local or share filesystem failure.
    #[error("file system: {0}")]
    Io(#[from] std::io::Error),
    /// FTP or FTPS failure.
    #[error("ftp: {0}")]
    Ftp(#[from] suppaftp::FtpError),
    /// The `sftp` program failed.
    #[error("sftp: {0}")]
    Sftp(String),
    /// Credential store failure.
    #[error("credential store: {0}")]
    Secret(String),
    /// The export name is already taken at the destination.
    #[error("{0} already exists at the destination")]
    Exists(String),
    /// The export could not be reserved, usually because another one is running.
    #[error(
        "could not reserve the export: {why}. If no other export is running, \
         delete the folder {lock} at the destination"
    )]
    Reserved {
        /// The folder that marks a running export.
        lock: String,
        /// What the server said.
        why: String,
    },
    /// What arrived differs from what was sent.
    #[error("uploaded copy of {0} does not match, so it was not published")]
    Mismatch(String),
    /// A name, host, user or folder with characters that are not allowed.
    #[error("invalid {0}")]
    Invalid(&'static str),
}

/// The folder that marks a running export of `files` on a server.
fn lock_name(files: &[Upload<'_>]) -> String {
    format!("{}.lock", files.first().map_or("export", |f| f.name))
}

/// Where to publish.
#[derive(Debug, Clone)]
pub enum Destination {
    /// A directory: local, mounted, or a UNC path to an SMB share.
    Folder(PathBuf),
    /// FTPS, or plain FTP if allowed.
    Ftp(FtpTarget),
    /// SFTP with a key.
    Sftp(SftpTarget),
}

/// Proof of what was published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Name of the database at the destination.
    pub name: String,
    /// Digest of the snapshot, verified after upload.
    pub sha256: String,
    /// Snapshot size.
    pub bytes: u64,
}

/// One file to publish.
pub(crate) struct Upload<'a> {
    pub local: &'a Path,
    pub name: &'a str,
}

/// Names are single plain components, safe on every destination and in an
/// `sftp` batch file.
pub(crate) fn check_name(name: &str) -> Result<(), Error> {
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if name.is_empty() || name.len() > 200 || name.starts_with(['.', '-']) || !plain {
        return Err(Error::Invalid("export name"));
    }
    Ok(())
}

/// Snapshot `database` and publish it as `name` plus `name.sha256`.
pub fn export(database: &Path, name: &str, to: &Destination) -> Result<Receipt, Error> {
    check_name(name)?;
    let snap = snapshot(database, name)?;
    let sum = format!("{name}.sha256");
    let files = [
        Upload {
            local: &snap.database,
            name,
        },
        Upload {
            local: &snap.checksum,
            name: &sum,
        },
    ];
    match to {
        Destination::Folder(dir) => folder::publish(dir, &files)?,
        Destination::Ftp(t) => ftp::publish(t, &files)?,
        Destination::Sftp(t) => sftp::publish(t, &files)?,
    }
    Ok(Receipt {
        name: name.to_string(),
        sha256: snap.sha256.clone(),
        bytes: snap.bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_could_escape_or_inject_are_refused() {
        for bad in [
            "",
            ".hidden",
            "-rf",
            "a/b",
            r"a\b",
            "..",
            "a b",
            "a\nrm x",
            "a\"b",
            &"x".repeat(201),
        ] {
            assert!(matches!(check_name(bad), Err(Error::Invalid(_))), "{bad:?}");
        }
        check_name("glorfindel-20261231T120000Z.db").unwrap();
    }

    #[test]
    fn a_bad_name_is_refused_before_touching_the_database() {
        let to = Destination::Folder("unused".into());
        assert!(matches!(
            export(Path::new("missing"), "../x", &to),
            Err(Error::Invalid(_))
        ));
    }
}
