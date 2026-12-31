//! What the operating system says about a file, and opening files safely.

use serde::{Deserialize, Serialize};
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since 1970 in UTC, the only time format stored on disk.
pub type Millis = i64;

/// Convert a system time. Dates before 1970 become negative.
///
/// ```
/// use glorfindel_core::meta::millis;
/// assert_eq!(millis(std::time::UNIX_EPOCH), 0);
/// ```
pub fn millis(time: SystemTime) -> Millis {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => after.as_millis() as Millis,
        Err(before) => -(before.duration().as_millis() as Millis),
    }
}

/// The current time.
pub fn now() -> Millis {
    millis(SystemTime::now())
}

/// A file's identity and dates at one moment.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    /// Size in bytes.
    pub size: u64,
    /// When the contents last changed, as claimed by the disk.
    pub modified: Option<Millis>,
    /// When the file was created, where the file system records it.
    pub created: Option<Millis>,
    /// When the file was last read. Often switched off or delayed.
    pub accessed: Option<Millis>,
    /// When anything about the file last changed. Setting `modified` back does
    /// not reset it. On Windows it takes an open file to read this.
    pub changed: Option<Millis>,
    /// Volume and inode on Unix, or volume serial and file index on Windows.
    pub file_id: Option<String>,
}

impl FileMeta {
    /// Collect the details that need no open file.
    pub fn from_metadata(meta: &Metadata) -> Self {
        Self {
            size: meta.len(),
            modified: meta.modified().ok().map(millis),
            created: meta.created().ok().map(millis),
            accessed: meta.accessed().ok().map(millis),
            changed: changed(meta),
            file_id: inode(meta),
        }
    }

    /// Collect the details of an open file, including its identity on Windows.
    pub fn from_file(file: &File) -> io::Result<Self> {
        let mut meta = Self::from_metadata(&file.metadata()?);
        add_file_index(file, &mut meta);
        Ok(meta)
    }

    /// Whether nothing suggests the contents changed between two looks.
    pub fn same_contents_likely(&self, other: &Self) -> bool {
        self.size == other.size
            && self.modified == other.modified
            && self.changed == other.changed
            && self.file_id == other.file_id
    }
}

#[cfg(unix)]
fn changed(meta: &Metadata) -> Option<Millis> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.ctime() * 1000 + meta.ctime_nsec() / 1_000_000)
}

#[cfg(unix)]
fn inode(meta: &Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    Some(format!("{:x}:{:x}", meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn add_file_index(_: &File, _: &mut FileMeta) {}

/// See `add_file_index`.
#[cfg(windows)]
fn changed(_: &Metadata) -> Option<Millis> {
    None
}

#[cfg(windows)]
fn inode(_: &Metadata) -> Option<String> {
    None
}

#[cfg(windows)]
fn add_file_index(file: &File, meta: &mut FileMeta) {
    meta.changed = glorfindel_winfile::change_time(file).ok().flatten();
    if let Ok(info) = winapi_util::file::information(file) {
        meta.file_id = Some(format!(
            "{:x}:{:x}",
            info.volume_serial_number(),
            info.file_index()
        ));
    }
}

/// Open a regular file for reading without following a link at the last step
/// and without hanging on a named pipe.
///
/// NOTE(2026-12-31, Claude): something can replace a file between listing and
/// opening it, so the type is checked again on the open handle.
#[cfg(unix)]
pub fn open_regular(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    require_regular(file)
}

/// Open a regular file for reading.
///
/// Links are skipped while walking folders. Windows gives no simple way to also
/// refuse one here without breaking OneDrive files, so a link swapped in at the
/// last moment would be followed. That is safe because the scanner only reads.
#[cfg(windows)]
pub fn open_regular(path: &Path) -> io::Result<File> {
    require_regular(OpenOptions::new().read(true).open(path)?)
}

fn require_regular(file: File) -> io::Result<File> {
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

/// Whether reading this file would download it from cloud storage first.
#[cfg(windows)]
pub fn cloud_only(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

/// Whether reading this file would download it from cloud storage first.
#[cfg(not(windows))]
pub fn cloud_only(_: &Metadata) -> bool {
    false
}

/// Whether the file's permissions mark it as a program.
#[cfg(unix)]
pub fn executable_bit(meta: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

/// Whether the file's permissions mark it as a program. Windows has no such mark.
#[cfg(not(unix))]
pub fn executable_bit(_: &Metadata) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn dates_before_1970_are_negative() {
        assert_eq!(millis(UNIX_EPOCH - Duration::from_millis(1500)), -1500);
        assert!(now() > 1_700_000_000_000);
    }

    #[test]
    fn identity_survives_a_rename_but_not_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b, c) = (
            dir.path().join("a"),
            dir.path().join("b"),
            dir.path().join("c"),
        );
        std::fs::write(&a, "hello").unwrap();
        let before = FileMeta::from_file(&open_regular(&a).unwrap()).unwrap();
        assert_eq!(before.size, 5);
        assert!(before.file_id.is_some());
        std::fs::copy(&a, &c).unwrap();
        std::fs::rename(&a, &b).unwrap();
        let renamed = FileMeta::from_file(&open_regular(&b).unwrap()).unwrap();
        let copied = FileMeta::from_file(&open_regular(&c).unwrap()).unwrap();
        assert_eq!(before.file_id, renamed.file_id);
        assert_ne!(before.file_id, copied.file_id);
    }

    #[test]
    fn any_difference_counts_as_a_possible_change() {
        let base = FileMeta {
            size: 1,
            modified: Some(2),
            created: Some(3),
            accessed: Some(4),
            changed: Some(5),
            file_id: Some("6".into()),
        };
        let read_later = FileMeta {
            accessed: Some(9),
            ..base.clone()
        };
        assert!(
            base.same_contents_likely(&read_later),
            "reading is not a change"
        );
        for other in [
            FileMeta {
                size: 9,
                ..base.clone()
            },
            FileMeta {
                modified: Some(9),
                ..base.clone()
            },
            FileMeta {
                changed: Some(9),
                ..base.clone()
            },
            FileMeta {
                file_id: None,
                ..base.clone()
            },
        ] {
            assert!(!base.same_contents_likely(&other), "{other:?}");
        }
    }

    #[test]
    fn a_change_shows_even_when_its_date_is_set_back() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "one").unwrap();
        let before = FileMeta::from_file(file.as_file()).unwrap();
        assert!(before.changed.is_some());
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(file.path(), "two").unwrap();
        let old = UNIX_EPOCH + Duration::from_millis(before.modified.unwrap() as u64);
        file.as_file().set_modified(old).unwrap();
        let after = FileMeta::from_file(file.as_file()).unwrap();
        assert_eq!(before.modified, after.modified);
        assert!(!before.same_contents_likely(&after));
    }

    #[test]
    fn directories_are_refused() {
        assert!(open_regular(tempfile::tempdir().unwrap().path()).is_err());
    }

    #[test]
    fn ordinary_files_are_not_cloud_only() {
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(!cloud_only(&file.as_file().metadata().unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn links_and_pipes_are_refused_without_hanging() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let (file, link, pipe) = (
            dir.path().join("f"),
            dir.path().join("l"),
            dir.path().join("p"),
        );
        std::fs::write(&file, "x").unwrap();
        symlink(&file, &link).unwrap();
        assert!(open_regular(&link).is_err());
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        assert!(open_regular(&pipe).is_err());
        assert!(!executable_bit(&file.metadata().unwrap()));
        std::fs::set_permissions(&file, PermissionsExt::from_mode(0o755)).unwrap();
        assert!(executable_bit(&file.metadata().unwrap()));
    }
}
