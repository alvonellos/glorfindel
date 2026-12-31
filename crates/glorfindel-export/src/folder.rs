//! Directory destinations, which covers SMB shares.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

use crate::snapshot::digest;
use crate::{Error, Upload};

/// 2026-12-31, Claude: the `.partial` files double as a reservation of the names.
/// All are created first, and only then are the final names checked, so of two
/// exporters one fails to reserve or sees the other's finished file. A rename that
/// refuses to replace would be simpler, but many shares do not offer one.
pub(crate) fn publish(dir: &Path, files: &[Upload<'_>]) -> Result<(), Error> {
    let partial = |f: &Upload<'_>| dir.join(format!("{}.partial", f.name));
    let mut held = Vec::new();
    let result = (|| {
        for f in files {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(partial(f))?;
            held.push((f, file));
        }
        for f in files {
            if dir.join(f.name).try_exists()? {
                return Err(Error::Exists(f.name.to_string()));
            }
        }
        for (f, out) in &mut held {
            io::copy(&mut File::open(f.local)?, out)?;
            out.sync_all()?;
            if digest(&mut File::open(partial(f))?)? != digest(&mut File::open(f.local)?)? {
                return Err(Error::Mismatch(f.name.to_string()));
            }
        }
        Ok(())
    })();
    // Closed first: Windows does not rename or delete an open file.
    let mut names: Vec<_> = held.into_iter().map(|(f, _)| f).collect();
    let result = result.and_then(|()| {
        while let Some(f) = names.first() {
            fs::rename(partial(f), dir.join(f.name))?;
            // No longer ours to clean up.
            names.remove(0);
        }
        Ok(())
    });
    for f in names {
        let _ = fs::remove_file(partial(f));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_both_files_and_leaves_no_partials() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::write(&src, b"data").unwrap();
        let share = tempfile::tempdir().unwrap();
        let files = [
            Upload {
                local: &src,
                name: "a",
            },
            Upload {
                local: &src,
                name: "a.sha256",
            },
        ];
        publish(share.path(), &files).unwrap();
        assert_eq!(fs::read(share.path().join("a")).unwrap(), b"data");
        assert_eq!(fs::read_dir(share.path()).unwrap().count(), 2);
    }

    #[test]
    fn existing_exports_and_foreign_partials_are_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::write(&src, b"new").unwrap();
        let files = [Upload {
            local: &src,
            name: "a",
        }];
        fs::write(dir.path().join("a"), b"old").unwrap();
        assert!(matches!(publish(dir.path(), &files), Err(Error::Exists(_))));
        assert_eq!(fs::read(dir.path().join("a")).unwrap(), b"old");
        fs::remove_file(dir.path().join("a")).unwrap();
        fs::write(dir.path().join("a.partial"), b"other").unwrap();
        assert!(publish(dir.path(), &files).is_err());
        assert_eq!(fs::read(dir.path().join("a.partial")).unwrap(), b"other");
    }

    /// 2026-12-31, Claude: from the code review of pull request 4.
    #[test]
    fn a_running_export_of_the_second_file_stops_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::write(&src, b"new").unwrap();
        let share = tempfile::tempdir().unwrap();
        fs::write(share.path().join("b.partial"), b"theirs").unwrap();
        let files = ["a", "b"].map(|name| Upload { local: &src, name });
        assert!(publish(share.path(), &files).is_err());
        assert!(!share.path().join("a").exists(), "nothing half published");
        assert!(!share.path().join("a.partial").exists());
        assert_eq!(fs::read(share.path().join("b.partial")).unwrap(), b"theirs");
    }

    #[test]
    fn a_failed_copy_leaves_nothing_behind() {
        let share = tempfile::tempdir().unwrap();
        let files = [Upload {
            local: Path::new("/definitely/missing"),
            name: "a",
        }];
        assert!(publish(share.path(), &files).is_err());
        assert_eq!(fs::read_dir(share.path()).unwrap().count(), 0);
    }

    #[test]
    fn an_unreachable_share_is_an_error() {
        let files = [Upload {
            local: Path::new("x"),
            name: "a",
        }];
        assert!(publish(Path::new("/definitely/missing"), &files).is_err());
    }
}
