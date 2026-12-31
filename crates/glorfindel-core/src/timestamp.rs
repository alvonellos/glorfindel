//! Proof files in the OpenTimestamps format, without the network part.
//!
//! OpenTimestamps servers, called calendars, collect hashes, combine them into a
//! tree, and put one root in a Bitcoin transaction every few hours. The answer to
//! a stamp is a recipe: which steps lead from the submitted hash to that root.
//! The proof file made here holds the recipe and can be checked by anyone with
//! the standard `ots` tool, without glorfindel and without its owner.
//!
//! NOTE(2026-12-31, owner's decision): seals are stamped through OpenTimestamps
//! because it is free. Solana waits for the "Proof of Health" step.
//!
//! NOTE(2026-12-31, Claude): only a salted hash of the seal is sent, so a
//! calendar can't tell which seal it is, or that two seals are related by
//! comparing them with published ones. Finishing a proof (`ots upgrade`) and
//! checking it (`ots verify`) are left to the standard tool on purpose. A second
//! implementation would add code to trust and gain nothing.

use crate::error::{Error, Result};
use sha2::{Digest, Sha256};

/// Start of every proof file, followed by format version 1.
const MAGIC: &[u8] = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01";
const SHA256: u8 = 0x08;
const APPEND: u8 = 0xf0;
const PREPEND: u8 = 0xf1;
const ATTESTATION: u8 = 0x00;
const FORK: u8 = 0xff;
const PENDING: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];

/// Longest calendar answer accepted.
pub const MAX_ANSWER: usize = 10_000;
/// The official client gives up at the same depth.
const MAX_DEPTH: usize = 256;

/// A file about to be stamped.
///
/// ```
/// use glorfindel_core::timestamp::Stamp;
/// let stamp = Stamp::new(b"some seal").unwrap();
/// // Salted, so stamping the same file twice sends different bytes.
/// assert_ne!(stamp.to_send(), Stamp::new(b"some seal").unwrap().to_send());
/// ```
pub struct Stamp {
    digest: [u8; 32],
    salt: [u8; 16],
}

impl Stamp {
    /// Prepare to stamp a file with these contents.
    pub fn new(contents: &[u8]) -> Result<Self> {
        let mut salt = [0; 16];
        getrandom::fill(&mut salt).map_err(|e| Error::Config(format!("no random numbers: {e}")))?;
        Ok(Self::with_salt(contents, salt))
    }

    fn with_salt(contents: &[u8], salt: [u8; 16]) -> Self {
        Self {
            digest: Sha256::digest(contents).into(),
            salt,
        }
    }

    /// The 32 bytes to send to a calendar. They reveal nothing about the file.
    pub fn to_send(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(self.digest)
            .chain_update(self.salt)
            .finalize()
            .into()
    }

    /// The proof file, given the calendars' answers.
    ///
    /// Answers must have passed [`check_answer`]. Returns `None` without any.
    pub fn proof(&self, answers: &[Vec<u8>]) -> Option<Vec<u8>> {
        let (last, others) = answers.split_last()?;
        let mut out = MAGIC.to_vec();
        out.push(SHA256);
        out.extend(self.digest);
        out.extend([APPEND, self.salt.len() as u8]);
        out.extend(self.salt);
        out.push(SHA256);
        for answer in others {
            out.push(FORK);
            out.extend(answer);
        }
        out.extend(last);
        Some(out)
    }
}

/// Make sure a calendar's answer is one complete, well-formed recipe that ends in
/// a promise or a proof. Without this, an error page would become a broken proof
/// that is only discovered years later.
///
/// Returns the addresses of the calendars that promise to finish the proof.
pub fn check_answer(bytes: &[u8]) -> Result<Vec<String>> {
    let mut reader = Reader { rest: bytes };
    let mut calendars = Vec::new();
    let complete = bytes.len() <= MAX_ANSWER
        && reader.recipe(MAX_DEPTH, &mut calendars).is_some()
        && reader.rest.is_empty();
    if !complete {
        return Err(Error::Timestamp(
            "the answer is not an OpenTimestamps proof",
        ));
    }
    Ok(calendars)
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        self.rest.split_off_first().copied()
    }

    /// A length in seven-bit groups, then that many bytes.
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let (mut length, mut shift) = (0usize, 0);
        loop {
            let byte = self.byte()?;
            length |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 14 {
                return None;
            }
        }
        self.rest.split_off(..length)
    }

    fn recipe(&mut self, depth: usize, calendars: &mut Vec<String>) -> Option<()> {
        let depth = depth.checked_sub(1)?;
        while self.rest.first() == Some(&FORK) {
            self.byte();
            self.step(depth, calendars)?;
        }
        self.step(depth, calendars)
    }

    fn step(&mut self, depth: usize, calendars: &mut Vec<String>) -> Option<()> {
        match self.byte()? {
            ATTESTATION => {
                let kind = self.rest.split_off(..8)?;
                let mut payload = Reader {
                    rest: self.bytes()?,
                };
                if kind == PENDING {
                    let address = std::str::from_utf8(payload.bytes()?).ok()?;
                    calendars.push(address.to_owned());
                }
                Some(())
            }
            APPEND | PREPEND => {
                let extra = self.bytes()?;
                (!extra.is_empty()).then_some(())?;
                self.recipe(depth, calendars)
            }
            // SHA-1, RIPEMD-160, SHA-256 and Keccak-256.
            0x02 | 0x03 | SHA256 | 0x67 => self.recipe(depth, calendars),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A promise by the calendar at `address`, as a calendar would send it.
    fn promise(address: &str) -> Vec<u8> {
        let mut out = vec![ATTESTATION];
        out.extend(PENDING);
        out.extend([address.len() as u8 + 1, address.len() as u8]);
        out.extend(address.as_bytes());
        out
    }

    fn answer(address: &str, extra: u8) -> Vec<u8> {
        [
            &[APPEND, 2, extra, extra, SHA256, PREPEND, 1, 9, SHA256][..],
            &promise(address),
        ]
        .concat()
    }

    /// Made with the official Python client's library from the same inputs, so
    /// this proves the two agree byte for byte.
    #[test]
    fn the_proof_file_matches_the_official_client() {
        let stamp = Stamp::with_salt(b"glorfindel", *b"0123456789abcdef");
        let answers = [
            answer("https://a.example", 7),
            answer("https://b.example", 8),
        ];
        let proof = stamp.proof(&answers).unwrap();
        assert_eq!(
            crate::hashing::hex(&proof),
            include_str!("../tests/data/two-calendars.ots.hex").trim()
        );
    }

    #[test]
    fn a_proof_needs_an_answer() {
        assert_eq!(Stamp::new(b"x").unwrap().proof(&[]), None);
    }

    #[test]
    fn only_a_salted_hash_is_sent() {
        let stamp = Stamp::with_salt(b"x", [1; 16]);
        assert_ne!(stamp.to_send(), stamp.digest);
        assert_ne!(stamp.to_send(), Stamp::with_salt(b"x", [2; 16]).to_send());
    }

    #[test]
    fn good_answers_name_their_calendars() {
        assert_eq!(
            check_answer(&answer("https://a.example", 7)).unwrap(),
            ["https://a.example"]
        );
        let mut fork = vec![FORK];
        fork.extend(promise("https://a"));
        fork.extend(answer("https://b", 8));
        assert_eq!(check_answer(&fork).unwrap(), ["https://a", "https://b"]);
        // An already finished proof has no calendar left to wait for.
        let bitcoin = [0, 5, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 1, 1, 42];
        assert!(check_answer(&bitcoin).unwrap().is_empty());
    }

    #[test]
    fn broken_answers_are_refused() {
        let good = answer("https://a.example", 7);
        for cut in 0..good.len() {
            assert!(check_answer(&good[..cut]).is_err(), "cut at {cut}");
        }
        let extra = [good.as_slice(), &[0]].concat();
        let page = b"<html>502 Bad Gateway</html>".to_vec();
        let endless = vec![SHA256; 5000];
        let huge = vec![SHA256; MAX_ANSWER + 1];
        let long_length = [&[APPEND, 0xff, 0xff, 0xff, 1][..], &good].concat();
        let empty_append = [&[APPEND, 0][..], &good].concat();
        for bad in [extra, page, endless, huge, long_length, empty_append] {
            assert!(check_answer(&bad).is_err());
        }
    }
}
