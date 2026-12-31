//! The fast partial hash: file size plus three 4 KiB samples.
//!
//! NOTE(2026-12-31, Claude): the owner first proposed 256-byte samples, or half
//! or a quarter of the file. Disks return at least 4 KiB at a time, so 4 KiB
//! costs the same as 256 bytes, while a quarter of a 4 GB file is still 1 GB of
//! reading. The owner's later message settled on three 4 KiB samples.
//!
//! **This is a hint, not proof.** Bytes outside the samples can change without
//! changing this hash, and malware can do that on purpose. It may decide what to
//! look at next, but never that a file is clean.

use std::io::{self, Read, Seek, SeekFrom};

/// Size of each sample.
pub const SAMPLE: u64 = 4096;

/// Files up to this size are hashed whole, since three seeks would cost more.
pub const WHOLE_FILE_LIMIT: u64 = 16 * 1024;

/// Keeps these hashes from ever being confused with another use of BLAKE3.
const CONTEXT: &str = "glorfindel 2026-12-31 fast partial hash v1";

/// Compute the fast hash of a file of the given size, as 64 hex digits.
///
/// Fails if the file is shorter than `size`, which means it changed meanwhile.
///
/// ```
/// use std::io::Cursor;
/// use glorfindel_core::hashing::fast::fast_hash;
/// let a = fast_hash(&mut Cursor::new(b"hello"), 5).unwrap();
/// let b = fast_hash(&mut Cursor::new(b"hellp"), 5).unwrap();
/// assert_ne!(a, b);
/// ```
pub fn fast_hash(file: &mut (impl Read + Seek), size: u64) -> io::Result<String> {
    let mut hasher = blake3::Hasher::new_derive_key(CONTEXT);
    hasher.update(&size.to_le_bytes());
    let mut sample = |start: u64, len: u64| -> io::Result<()> {
        let mut buffer = vec![0u8; len as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut buffer)?;
        hasher.update(&buffer);
        Ok(())
    };
    if size <= WHOLE_FILE_LIMIT {
        sample(0, size)?;
    } else {
        sample(0, SAMPLE)?;
        sample(size / 2 - SAMPLE / 2, SAMPLE)?;
        sample(size - SAMPLE, SAMPLE)?;
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn of(data: &[u8]) -> String {
        fast_hash(&mut Cursor::new(data), data.len() as u64).unwrap()
    }

    #[test]
    fn small_files_are_hashed_whole() {
        let mut data = vec![7u8; WHOLE_FILE_LIMIT as usize];
        let before = of(&data);
        // Offset 5000 lies outside all three samples of a larger file.
        data[5000] = 8;
        assert_ne!(before, of(&data));
    }

    #[test]
    fn each_sample_of_a_large_file_counts() {
        let data = vec![7u8; 100_000];
        for offset in [
            0,
            4095,
            50_000 - 2048,
            50_000 + 2047,
            100_000 - 4096,
            99_999,
        ] {
            let mut changed = data.clone();
            changed[offset] = 8;
            assert_ne!(of(&data), of(&changed), "offset {offset}");
        }
    }

    #[test]
    fn bytes_between_samples_are_not_seen() {
        // This is the documented blind spot. If it ever "passes" the other way,
        // the hash format changed and stored hashes no longer match.
        let data = vec![7u8; 100_000];
        let mut changed = data.clone();
        changed[20_000] = 8;
        assert_eq!(of(&data), of(&changed));
    }

    #[test]
    fn size_is_part_of_the_hash() {
        assert_ne!(of(&vec![0u8; 100_000]), of(&vec![0u8; 100_001]));
        assert_ne!(of(b""), of(b"\0"));
    }

    #[test]
    fn a_file_shorter_than_claimed_is_an_error() {
        assert!(fast_hash(&mut Cursor::new(b"abc"), 4).is_err());
        assert!(fast_hash(&mut Cursor::new(b"abc"), 50_000).is_err());
    }

    #[test]
    fn format_is_stable() {
        // Stored hashes must stay comparable between releases.
        assert_eq!(
            of(b"hello"),
            "f2fb367e4b508b42b3529a64b42279b86b96f4afa23bb352eb9a98237f5802d4"
        );
    }
}
