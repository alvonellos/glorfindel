//! Spotting files that seem to hold a password, token or private key.
//!
//! NOTE(2026-12-31, owner's request): find high-entropy secrets and exclude
//! those files. They are still hashed and recorded locally, but left out of
//! lookups on outside services. Only a yes or no leaves this module, never the
//! secret itself.
//!
//! NOTE(2026-12-31, Claude): randomness alone is a poor test, because hashes,
//! lock files and embedded pictures look just as random. A random value counts
//! only next to a word like "password". Well-known key formats always count.
//! Malware could include a fake secret to avoid being looked up, so excluded
//! programs are always listed for the user instead of quietly dropped. Compiled
//! programs are never excluded, because only text is examined.

/// Only the start of very large text files is examined.
const LIMIT: usize = 16 * 1024 * 1024;
/// Longer lines are examined in pieces.
const LINE: usize = 8 * 1024;

const WORDS: &[&str] = &[
    "secret",
    "token",
    "passw",
    "pwd",
    "api_key",
    "apikey",
    "api-key",
    "private",
    "credential",
    "auth",
    "access_key",
    "accesskey",
];

/// Well-known formats: what they start with and how many characters follow.
const FORMATS: &[(&str, usize)] = &[
    ("AKIA", 16),
    ("ASIA", 16),
    ("ghp_", 30),
    ("gho_", 30),
    ("ghs_", 30),
    ("github_pat_", 50),
    ("glpat-", 20),
    ("xoxb-", 20),
    ("xoxp-", 20),
    ("sk_live_", 20),
    ("sk-ant-", 30),
    ("AIza", 35),
];

/// How the file's text is stored.
///
/// NOTE(2026-12-31, Claude): Windows writes registry exports and much PowerShell
/// output as UTF-16, where every second byte of plain text is zero. Those files
/// used to pass for programs, so secrets in them went unnoticed.
#[derive(Clone, Copy)]
enum Text {
    /// One byte per plain character.
    Bytes,
    /// UTF-16, with the position of the low byte in each pair.
    Wide(usize),
}

/// Tell the two apart by the file's first bytes.
fn detect(start: &[u8]) -> Text {
    let wide = |zero: usize| {
        start.len() == START
            && start
                .iter()
                .enumerate()
                .all(|(i, b)| (*b == 0) == (i % 2 == zero))
    };
    match start {
        [0xff, 0xfe, ..] => Text::Wide(0),
        [0xfe, 0xff, ..] => Text::Wide(1),
        _ if wide(1) => Text::Wide(0),
        _ if wide(0) => Text::Wide(1),
        _ => Text::Bytes,
    }
}

/// How many bytes are collected before deciding.
const START: usize = 8;

/// Watches a file's contents as they stream past.
///
/// ```
/// use glorfindel_core::secrets::Finder;
/// let mut finder = Finder::default();
/// finder.update(b"-----BEGIN PRIVATE KEY-----\n");
/// assert!(finder.finish());
/// ```
#[derive(Default)]
pub struct Finder {
    start: Vec<u8>,
    text: Option<Text>,
    /// First byte of a UTF-16 pair that was split between two parts.
    half: Option<u8>,
    line: Vec<u8>,
    seen: usize,
    binary: bool,
    found: bool,
}

impl Finder {
    /// Look at the next part of the file.
    pub fn update(&mut self, data: &[u8]) {
        if self.binary || self.seen >= LIMIT {
            return;
        }
        self.seen += data.len();
        if self.text.is_some() {
            return self.decode(data);
        }
        self.start.extend(data);
        if self.start.len() >= START {
            self.begin();
        }
    }

    /// Decide how the text is stored and examine what was collected.
    fn begin(&mut self) {
        let start = std::mem::take(&mut self.start);
        self.text = Some(detect(&start[..start.len().min(START)]));
        self.decode(&start);
    }

    fn decode(&mut self, data: &[u8]) {
        let Some(Text::Wide(low)) = self.text else {
            return self.take(data);
        };
        let mut bytes = self.half.take().into_iter().chain(data.iter().copied());
        let mut plain = Vec::with_capacity(data.len() / 2 + 1);
        while let Some(first) = bytes.next() {
            let Some(second) = bytes.next() else {
                self.half = Some(first);
                break;
            };
            let pair = [first, second];
            // Anything beyond plain characters can't be part of a key.
            plain.push(if pair[1 - low] == 0 { pair[low] } else { 0xff });
        }
        self.take(&plain);
    }

    fn take(&mut self, data: &[u8]) {
        // Checked even after a find, since a zero byte means this is not text.
        if data.contains(&0) {
            self.binary = true;
        }
        if self.binary || self.found {
            return;
        }
        for part in data.split_inclusive(|b| *b == b'\n') {
            for piece in part.chunks(LINE) {
                self.line.extend(piece);
                if piece.ends_with(b"\n") || self.line.len() >= LINE {
                    self.examine();
                }
            }
        }
    }

    fn examine(&mut self) {
        self.found |= line_has_secret(&String::from_utf8_lossy(&self.line));
        self.line.clear();
    }

    /// Whether anything was found.
    pub fn finish(mut self) -> bool {
        if self.text.is_none() {
            self.begin();
        }
        self.examine();
        self.found && !self.binary
    }
}

fn line_has_secret(line: &str) -> bool {
    if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
        return true;
    }
    if line.len() < 16 {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    let suspicious = WORDS.iter().any(|word| lower.contains(word));
    line.split(|c: char| !(c.is_ascii_alphanumeric() || "+/_=-.".contains(c)))
        .any(|token| known_format(token) || suspicious && looks_random(token))
}

fn known_format(token: &str) -> bool {
    FORMATS.iter().any(|(start, following)| {
        // The token may still have "NAME=" in front of it.
        token.rfind(start).is_some_and(|at| {
            let clean_start = at == 0 || !token.as_bytes()[at - 1].is_ascii_alphanumeric();
            let rest = &token[at + start.len()..];
            clean_start && rest.len() >= *following && entropy(rest) >= 3.0
        })
    })
}

fn looks_random(token: &str) -> bool {
    let value = token
        .trim_end_matches('=')
        .rsplit('=')
        .next()
        .unwrap_or(token);
    let digits = value.bytes().any(|b| b.is_ascii_digit());
    let letters = value.bytes().any(|b| b.is_ascii_alphabetic());
    let path_like = value.matches(['/', '.']).count() > 2;
    let needed = if value.len() >= 32 { 3.5 } else { 3.8 };
    value.len() >= 20 && digits && letters && !path_like && entropy(value) >= needed
}

/// Shannon entropy in bits per character: 0 for "aaaa", at most 6 for base64.
///
/// ```
/// use glorfindel_core::secrets::entropy;
/// assert_eq!(entropy("aaaa"), 0.0);
/// assert_eq!(entropy("abcd"), 2.0);
/// ```
pub fn entropy(text: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in text.bytes() {
        counts[usize::from(b)] += 1;
    }
    let total = text.len() as f64;
    counts
        .iter()
        .filter(|n| **n > 0)
        .map(|n| f64::from(*n) / total)
        .map(|p| -p * p.log2())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> bool {
        let mut finder = Finder::default();
        finder.update(text.as_bytes());
        finder.finish()
    }

    // The samples are assembled from pieces, so that this file does not itself
    // set off secret scanners. None of them is a real key.
    const RANDOM: &str = "q7Rz2LmX9vKp4TsW8bNc";

    #[test]
    fn real_looking_secrets_are_found() {
        for text in [
            format!("password = \"{RANDOM}{RANDOM}\""),
            format!("export API_KEY={RANDOM}aZ3"),
            format!("aws_id: {}{}", "AKIA", "Q3EXR7TPLMZ2WVN4"),
            format!("x={}{RANDOM}{RANDOM}", "ghp_"),
            format!("-----BEGIN RSA {} KEY-----", "PRIVATE"),
        ] {
            assert!(secret(&text), "{text}");
        }
    }

    #[test]
    fn ordinary_text_is_not_flagged() {
        let checksum = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        for text in [
            "",
            "Please reset your password before Friday the 14th.",
            "password = os.environ[\"DATABASE_PASSWORD\"]",
            "token_path = /usr/share/some/long/path/v2/tokens.d/file",
            "password = aaaaaaaaaaaaaaaaaaaaaaaaaaaa1",
            "AKIA is the prefix, MYAKIAQ3EXR7TPLMZ2WVN4 is not a key",
            &format!("sha256 {checksum}"),
        ] {
            assert!(!secret(text), "{text}");
        }
    }

    #[test]
    fn chunk_boundaries_and_long_lines_do_not_hide_a_secret() {
        let text = format!("{}\nsecret={RANDOM}{RANDOM}\nend", "x ".repeat(LINE));
        let mut finder = Finder::default();
        text.as_bytes().chunks(5).for_each(|c| finder.update(c));
        assert!(finder.finish());
    }

    #[test]
    fn binary_files_are_never_flagged() {
        let mut finder = Finder::default();
        finder.update(format!("secret={RANDOM}{RANDOM}\n").as_bytes());
        finder.update(b"\0\x01");
        finder.update(b"more");
        assert!(!finder.finish());
    }

    #[test]
    fn windows_text_files_are_read_too() {
        let text = format!("name=x\r\npassword = {RANDOM}{RANDOM}\r\né");
        let little = |t: &str| {
            t.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let big = |t: &str| {
            t.encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect::<Vec<_>>()
        };
        let marked = format!("\u{feff}{text}");
        for wide in [little(&marked), big(&marked), little(&text), big(&text)] {
            for size in [1, 7, wide.len()] {
                let mut finder = Finder::default();
                wide.chunks(size).for_each(|c| finder.update(c));
                assert!(finder.finish(), "in parts of {size}");
            }
            let mut program = Finder::default();
            program.update(&wide);
            program.update(&[0; 4]);
            assert!(!program.finish(), "zero characters mean this is not text");
        }
        assert!(!Finder::default().finish());
    }

    #[test]
    fn very_large_files_are_examined_only_at_the_start() {
        let mut finder = Finder {
            seen: LIMIT,
            ..Default::default()
        };
        finder.update(format!("secret={RANDOM}{RANDOM}\n").as_bytes());
        assert!(!finder.finish());
    }
}
