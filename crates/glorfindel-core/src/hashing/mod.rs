//! File hashing: every hash the project needs, from one read of the file.
//!
//! NOTE(2026-12-31, Claude): the owner asked for SHA-256, SHA-1, MD5, SSDEEP
//! and a fast partial hash that all map to each other. Reading is the slow part,
//! so one streaming pass feeds all of them.

pub mod fast;
pub mod ssdeep;

use crate::{filetype, secrets};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::io::{self, Read};

/// How much is read from disk at a time.
const CHUNK: usize = 256 * 1024;

/// All the hashes of one file's contents, in lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Digests {
    /// The identity of the contents. Verdicts are only ever attached to this.
    pub sha256: String,
    /// Kept because many public hash lists use it.
    pub sha1: String,
    /// Kept because many public hash lists use it. MD5 collisions are easy to make.
    pub md5: String,
    /// Similarity hash. `None` when the file is too large for the format.
    pub ssdeep: Option<String>,
}

/// What one full read of a file produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contents {
    /// The hashes.
    pub digests: Digests,
    /// Bytes actually read, which can differ from the size the disk reported.
    pub size: u64,
    /// Detected from the contents, never from the file name.
    pub mime: String,
    /// Whether it seems to hold a password or key.
    pub secret: bool,
}

/// Lowercase hex.
///
/// ```
/// assert_eq!(glorfindel_core::hashing::hex(&[0x0f, 0xa0]), "0fa0");
/// ```
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
    out
}

/// Decode hex of either case. Returns `None` for anything that is not hex.
///
/// ```
/// use glorfindel_core::hashing::unhex;
/// assert_eq!(unhex("0FA0"), Some(vec![0x0f, 0xa0]));
/// assert_eq!(unhex("xyz"), None);
/// ```
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

/// Read a stream to its end and compute every hash on the way.
///
/// ```
/// let c = glorfindel_core::hashing::hash_reader(&b"abc"[..]).unwrap();
/// assert_eq!(c.digests.md5, "900150983cd24fb0d6963f7d28e17f72");
/// assert_eq!(c.size, 3);
/// ```
pub fn hash_reader(mut reader: impl Read) -> io::Result<Contents> {
    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1::new();
    let mut md5 = Md5::new();
    let mut fuzzy = ssdeep::Hasher::new();
    let mut head: Vec<u8> = Vec::new();
    let mut secrets = secrets::Finder::default();
    let mut size = 0u64;
    let mut buffer = vec![0u8; CHUNK];
    loop {
        let n = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let data = &buffer[..n];
        if head.len() < filetype::SNIFF_BYTES {
            let want = filetype::SNIFF_BYTES - head.len();
            head.extend_from_slice(&data[..n.min(want)]);
        }
        sha256.update(data);
        sha1.update(data);
        md5.update(data);
        fuzzy.update(data);
        secrets.update(data);
        size += n as u64;
    }
    Ok(Contents {
        digests: Digests {
            sha256: hex(&sha256.finalize()),
            sha1: hex(&sha1.finalize()),
            md5: hex(&md5.finalize()),
            ssdeep: fuzzy.finish(),
        },
        size,
        mime: filetype::detect(&head).to_owned(),
        secret: secrets.finish(),
    })
}

#[cfg(test)]
mod tests;
