//! Vault file format: a magic header, then every byte XOR `0xA5`.
//!
//! 2026-12-31: this is disarming, not encryption. It stops a quarantined file
//! from being run by accident or flagged again by another scanner.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::model::Error;

const MAGIC: &[u8] = b"GLFQ1\n";
const KEY: u8 = 0xA5;

/// Lower-case hex SHA-256 of a file, streamed.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    pump(&mut File::open(path)?, &mut io::sink(), 0, 0)
}

/// Copy `from` to `to`, XOR-ing what is read by `mask_in` before hashing and
/// what is written by `mask_out` after. Returns the digest of the plain bytes.
fn pump(from: &mut dyn Read, to: &mut dyn Write, mask_in: u8, mask_out: u8) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let chunk = &mut buf[..n];
        chunk.iter_mut().for_each(|b| *b ^= mask_in);
        hash.update(&*chunk);
        chunk.iter_mut().for_each(|b| *b ^= mask_out);
        to.write_all(chunk)?;
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn create_new(path: &Path) -> Result<File, Error> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => Error::WouldOverwrite(path.to_path_buf()),
            _ => Error::Io(e),
        })
}

/// Keep the modified time and permissions, so a restored script is still
/// executable and keeps its scan priority. Set-user-id and similar bits are
/// dropped: restoring as administrator must not create a privileged program.
fn carry_details(from: &File, to: &File) -> io::Result<()> {
    let meta = from.metadata()?;
    to.set_modified(meta.modified()?)?;
    #[allow(unused_mut)]
    let mut perms = meta.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode((perms.mode() & 0o777) | 0o400);
    }
    to.set_permissions(perms)
}

/// Write an encoded copy of `source` to `vault`, refusing if the plain bytes
/// do not hash to `expected`. Nothing is left behind on failure.
pub(crate) fn seal(source: &Path, vault: &Path, expected: &str) -> Result<(), Error> {
    let mut input = File::open(source)?;
    let mut out = create_new(vault)?;
    let result = (|| {
        out.write_all(MAGIC)?;
        let got = pump(&mut input, &mut out, 0, KEY)?;
        out.sync_all()?;
        if got != expected {
            return Err(Error::HashMismatch(source.to_path_buf()));
        }
        carry_details(&input, &out)?;
        Ok(())
    })();
    if result.is_err() {
        drop(out);
        let _ = std::fs::remove_file(vault);
    }
    result
}

/// Check that a vault entry still decodes to the judged bytes.
pub(crate) fn verify(vault: &Path, expected: &str) -> Result<(), Error> {
    let mut input = File::open(vault)?;
    let mut magic = [0u8; MAGIC.len()];
    let corrupt = || Error::CorruptVault(vault.to_path_buf());
    if input.read_exact(&mut magic).is_err() || magic != MAGIC {
        return Err(corrupt());
    }
    if pump(&mut input, &mut io::sink(), KEY, 0)? != expected {
        return Err(corrupt());
    }
    Ok(())
}

/// Decode `vault` into a new file at `target`, verifying the digest.
pub(crate) fn unseal(vault: &Path, target: &Path, expected: &str) -> Result<(), Error> {
    let mut input = File::open(vault)?;
    let mut magic = [0u8; MAGIC.len()];
    if input.read_exact(&mut magic).is_err() || magic != MAGIC {
        return Err(Error::CorruptVault(vault.to_path_buf()));
    }
    let mut out = create_new(target)?;
    let result = (|| {
        let got = pump(&mut input, &mut out, KEY, 0)?;
        out.sync_all()?;
        if got != expected {
            return Err(Error::CorruptVault(vault.to_path_buf()));
        }
        carry_details(&input, &out)?;
        Ok(())
    })();
    if result.is_err() {
        drop(out);
        let _ = std::fs::remove_file(target);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn setup(content: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("src");
        std::fs::write(&p, content).unwrap();
        (dir, p)
    }

    #[test]
    fn hashes_match_the_published_vector() {
        let (_d, p) = setup(b"abc");
        assert_eq!(sha256_file(&p).unwrap(), ABC);
    }

    #[test]
    fn seal_then_unseal_is_identity_across_buffer_edges() {
        for len in [0usize, 1, 65_535, 65_536, 200_001] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let (d, p) = setup(&data);
            let digest = sha256_file(&p).unwrap();
            let (v, out) = (d.path().join("v"), d.path().join("out"));
            seal(&p, &v, &digest).unwrap();
            unseal(&v, &out, &digest).unwrap();
            assert_eq!(std::fs::read(out).unwrap(), data, "len {len}");
        }
    }

    #[test]
    fn vault_bytes_are_not_the_original() {
        let (d, p) = setup(b"abc");
        let v = d.path().join("v");
        seal(&p, &v, ABC).unwrap();
        let raw = std::fs::read(v).unwrap();
        assert_eq!(raw, [MAGIC, &[b'a' ^ KEY, b'b' ^ KEY, b'c' ^ KEY]].concat());
    }

    #[test]
    fn wrong_digest_leaves_no_vault_file() {
        let (d, p) = setup(b"abcd");
        let v = d.path().join("v");
        assert!(matches!(seal(&p, &v, ABC), Err(Error::HashMismatch(_))));
        assert!(!v.exists());
    }

    #[test]
    fn seal_and_unseal_never_overwrite() {
        let (d, p) = setup(b"abc");
        let v = d.path().join("v");
        seal(&p, &v, ABC).unwrap();
        assert!(matches!(seal(&p, &v, ABC), Err(Error::WouldOverwrite(_))));
        assert!(matches!(unseal(&v, &p, ABC), Err(Error::WouldOverwrite(_))));
        assert_eq!(std::fs::read(p).unwrap(), b"abc");
    }

    #[test]
    fn verify_accepts_only_the_judged_bytes() {
        let (d, p) = setup(b"abc");
        let v = d.path().join("v");
        seal(&p, &v, ABC).unwrap();
        verify(&v, ABC).unwrap();
        for damaged in [&b""[..], b"NOPE!\nabc", MAGIC] {
            std::fs::write(&v, damaged).unwrap();
            assert!(matches!(verify(&v, ABC), Err(Error::CorruptVault(_))));
        }
    }

    #[test]
    fn damaged_vault_is_detected_and_no_output_remains() {
        let (d, p) = setup(b"abc");
        let (v, out) = (d.path().join("v"), d.path().join("out"));
        for damaged in [
            &b"xx"[..],
            &b"NOPE!\nabc"[..],
            &[MAGIC, &b"zz"[..]].concat(),
        ] {
            std::fs::write(&v, damaged).unwrap();
            assert!(matches!(unseal(&v, &out, ABC), Err(Error::CorruptVault(_))));
            assert!(!out.exists());
        }
        drop(p);
    }
}
