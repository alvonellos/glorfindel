//! Directory destinations, which covers SMB shares.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

use crate::snapshot::digest;
use crate::{Error, Upload};

pub(crate) fn publish(dir: &Path, files: &[Upload<'_>]) -> Result<(), Error> {
    for f in files {
        if dir.join(f.name).try_exists()? {
            return Err(Error::Exists(f.name.to_string()));
        }
    }
    for f in files {
        let partial = dir.join(format!("{}.partial", f.name));
        // `create_new`: two computers exporting at once cannot share a file.
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial)?;
        let result = (|| {
            io::copy(&mut File::open(f.local)?, &mut out)?;
            out.sync_all()?;
            if digest(&mut File::open(&partial)?)? != digest(&mut File::open(f.local)?)? {
                return Err(Error::Mismatch(f.name.to_string()));
            }
            Ok(())
        })();
        drop(out);
        let result = result.and_then(|()| Ok(fs::rename(&partial, dir.join(f.name))?));
        if result.is_err() {
            let _ = fs::remove_file(&partial);
        }
        result?;
    }
    Ok(())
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
