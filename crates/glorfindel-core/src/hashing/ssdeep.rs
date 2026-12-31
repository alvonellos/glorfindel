//! SSDEEP similarity hashing (context-triggered piecewise hashing).
//!
//! Two files that share long runs of bytes get similar hashes, so a lightly
//! modified copy of a known file can be spotted.
//!
//! NOTE(2026-12-31, Claude): written here rather than imported. The Rust crate
//! that matches the official tool is GPL, which conflicts with this repository's
//! Unlicense, and the MIT one counts file sizes in 32 bits, so it goes wrong
//! above 4 GiB. The tests compare this code with output from the official
//! `ssdeep` 2.14 program.

const MIN_BLOCK: u64 = 3;
const LENGTH: usize = 64;
const LEVELS: usize = 31;
const WINDOW: usize = 7;
const PRIME: u32 = 0x0100_0193;
const INIT: u32 = 0x2802_1967;
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn symbol(hash: u32) -> u8 {
    BASE64[(hash % 64) as usize]
}

fn block_size(level: usize) -> u64 {
    MIN_BLOCK << level
}

/// The rolling hash over the last seven bytes, which decides where pieces end.
#[derive(Default)]
struct Roll {
    window: [u8; WINDOW],
    h1: u32,
    h2: u32,
    h3: u32,
    position: usize,
}

impl Roll {
    fn push(&mut self, byte: u8) -> u32 {
        let value = u32::from(byte);
        self.h2 = self
            .h2
            .wrapping_sub(self.h1)
            .wrapping_add(WINDOW as u32 * value);
        self.h1 = self
            .h1
            .wrapping_add(value)
            .wrapping_sub(u32::from(self.window[self.position]));
        self.window[self.position] = byte;
        self.position = (self.position + 1) % WINDOW;
        self.h3 = (self.h3 << 5) ^ value;
        self.sum()
    }

    fn sum(&self) -> u32 {
        self.h1.wrapping_add(self.h2).wrapping_add(self.h3)
    }
}

/// The running signature for one block size.
#[derive(Clone, Copy)]
struct Level {
    hash: u32,
    half_hash: u32,
    digest: [u8; LENGTH],
    half_digest: u8,
    len: usize,
}

impl Level {
    const fn new(hash: u32, half_hash: u32) -> Self {
        Self {
            hash,
            half_hash,
            digest: [0; LENGTH],
            half_digest: 0,
            len: 0,
        }
    }
}

/// Streaming SSDEEP hasher.
///
/// ```
/// use glorfindel_core::hashing::ssdeep::Hasher;
/// let mut h = Hasher::new();
/// h.update(b"");
/// assert_eq!(h.finish().unwrap(), "3::");
/// ```
pub struct Hasher {
    levels: Vec<Level>,
    /// First level still worth updating. Smaller block sizes are full.
    start: usize,
    roll: Roll,
    size: u64,
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Hasher {
    /// Start a new hash.
    pub fn new() -> Self {
        Self {
            levels: vec![Level::new(INIT, INIT)],
            start: 0,
            roll: Roll::default(),
            size: 0,
        }
    }

    /// Add more of the file.
    pub fn update(&mut self, data: &[u8]) {
        self.size += data.len() as u64;
        for &byte in data {
            self.step(byte);
        }
    }

    fn step(&mut self, byte: u8) {
        let rolled = u64::from(self.roll.push(byte));
        for level in &mut self.levels[self.start..] {
            level.hash = level.hash.wrapping_mul(PRIME) ^ u32::from(byte);
            level.half_hash = level.half_hash.wrapping_mul(PRIME) ^ u32::from(byte);
        }
        let mut i = self.start;
        while i < self.levels.len() {
            let block = block_size(i);
            if rolled % block != block - 1 {
                break;
            }
            // The first piece at this size means the next size up is needed too.
            if self.levels[i].len == 0 && self.levels.len() < LEVELS {
                let last = self.levels[self.levels.len() - 1];
                self.levels.push(Level::new(last.hash, last.half_hash));
            }
            let level = &mut self.levels[i];
            level.digest[level.len] = symbol(level.hash);
            level.half_digest = symbol(level.half_hash);
            if level.len < LENGTH - 1 {
                level.len += 1;
                level.hash = INIT;
                if level.len < LENGTH / 2 {
                    level.half_hash = INIT;
                    level.half_digest = 0;
                }
            } else if self.levels.len() - self.start >= 2
                && block_size(self.start) * (LENGTH as u64) < self.size
                && self.levels[self.start + 1].len >= LENGTH / 2
            {
                self.start += 1;
            }
            i += 1;
        }
    }

    /// Finish and return the hash, or `None` if the file is beyond the format's
    /// limit of about 192 GiB.
    pub fn finish(&self) -> Option<String> {
        let mut i = self.start;
        while block_size(i) * (LENGTH as u64) < self.size {
            i += 1;
            if i >= LEVELS {
                return None;
            }
        }
        i = i.min(self.levels.len() - 1);
        while i > self.start && self.levels[i].len < LENGTH / 2 {
            i -= 1;
        }
        let pending = self.roll.sum() != 0;
        let level = &self.levels[i];
        let mut out = format!("{}:", block_size(i)).into_bytes();
        out.extend(&level.digest[..level.len]);
        if pending {
            out.push(symbol(level.hash));
        } else if level.digest[level.len] != 0 {
            out.push(level.digest[level.len]);
        }
        out.push(b':');
        if let Some(next) = self.levels.get(i + 1) {
            out.extend(&next.digest[..next.len.min(LENGTH / 2 - 1)]);
            if pending {
                out.push(symbol(next.half_hash));
            } else if next.half_digest != 0 {
                out.push(next.half_digest);
            }
        } else if pending {
            out.push(symbol(level.hash));
        }
        String::from_utf8(out).ok()
    }
}

/// Split a hash into its block size and two signatures.
///
/// ```
/// use glorfindel_core::hashing::ssdeep::parse;
/// assert_eq!(parse("3:abc:d"), Some((3, "abc", "d")));
/// assert_eq!(parse("not a hash"), None);
/// ```
pub fn parse(hash: &str) -> Option<(u64, &str, &str)> {
    let mut parts = hash.splitn(3, ':');
    let block: u64 = parts.next()?.parse().ok()?;
    let first = parts.next()?;
    let second = parts.next()?;
    let known = (0..LEVELS).any(|level| block_size(level) == block);
    (known && first.len() <= LENGTH && second.len() <= LENGTH).then_some((block, first, second))
}

/// Runs of the same character say little about similarity, so cut them to three.
fn squash(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    for &c in text.as_bytes() {
        if !out.ends_with(&[c, c, c]) {
            out.push(c);
        }
    }
    out
}

/// Edit distance where a replacement counts as a removal plus an insertion.
fn distance(a: &[u8], b: &[u8]) -> usize {
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut row = vec![i + 1];
        for (j, y) in b.iter().enumerate() {
            let replaced = previous[j] + if x == y { 0 } else { 2 };
            row.push(replaced.min(previous[j + 1] + 1).min(row[j] + 1));
        }
        previous = row;
    }
    previous[b.len()]
}

fn score(a: &[u8], b: &[u8], block: u64) -> u32 {
    // Without seven characters in common, any score would be chance.
    let related = a
        .windows(WINDOW)
        .any(|run| b.windows(WINDOW).any(|other| run == other));
    if !related {
        return 0;
    }
    let scaled = distance(a, b) * LENGTH / (a.len() + b.len());
    let similarity = 100 - (100 * scaled / LENGTH).min(100) as u64;
    // Small files have short signatures, which match by accident more easily.
    let cap = if block >= (99 + WINDOW as u64) / WINDOW as u64 * MIN_BLOCK {
        100
    } else {
        block / MIN_BLOCK * a.len().min(b.len()) as u64
    };
    similarity.min(cap) as u32
}

/// How similar two hashes are, from 0 (unrelated or not comparable) to 100.
///
/// ```
/// use glorfindel_core::hashing::ssdeep::compare;
/// let h = "3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C";
/// assert_eq!(compare(h, h), 100);
/// assert_eq!(compare(h, "nonsense"), 0);
/// ```
pub fn compare(left: &str, right: &str) -> u32 {
    let (Some((block_a, a1, a2)), Some((block_b, b1, b2))) = (parse(left), parse(right)) else {
        return 0;
    };
    let (a1, a2, b1, b2) = (squash(a1), squash(a2), squash(b1), squash(b2));
    if block_a == block_b {
        if a1 == b1 && a2 == b2 {
            return 100;
        }
        score(&a1, &b1, block_a).max(score(&a2, &b2, block_a * 2))
    } else if block_a * 2 == block_b {
        score(&a2, &b1, block_b)
    } else if block_b * 2 == block_a {
        score(&a1, &b2, block_a)
    } else {
        0
    }
}

#[cfg(test)]
#[path = "ssdeep_tests.rs"]
mod tests;
