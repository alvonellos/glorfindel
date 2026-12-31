//! Makes text from the scanned machine safe to draw.
//!
//! 2026-12-31 Claude (for alvonellos): file names are chosen by whoever wrote the
//! file, including malware. A raw escape byte can rewrite the screen and a
//! right-to-left override can make `gpj.exe` read as `exe.jpg`, so every such
//! character is shown as a visible code point instead of being obeyed.

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// True for characters that change how surrounding text is displayed.
fn is_hostile(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{FEFF}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}')
}

/// Replaces hostile characters with `<U+XXXX>`.
///
/// ```
/// use glorfindel_tui::sanitize::clean;
/// assert_eq!(clean("photo\u{202E}gpj.exe"), "photo<U+202E>gpj.exe");
/// assert_eq!(clean("plain.txt"), "plain.txt");
/// ```
pub fn clean(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if is_hostile(c) {
            out.push_str(&format!("<U+{:04X}>", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// True when [`clean`] would change the text, which is itself suspicious.
///
/// ```
/// use glorfindel_tui::sanitize::is_deceptive;
/// assert!(is_deceptive("a\u{202E}b"));
/// assert!(!is_deceptive("ab"));
/// ```
pub fn is_deceptive(input: &str) -> bool {
    input.chars().any(is_hostile)
}

/// Cleans `input` and shortens it to `width` columns, cutting the middle so the
/// drive and the file name both stay readable.
///
/// ```
/// use glorfindel_tui::sanitize::fit;
/// assert_eq!(fit("C:/Users/user/Downloads/setup.exe", 20), "C:/Use...s/setup.exe");
/// assert_eq!(fit("short", 20), "short");
/// ```
pub fn fit(input: &str, width: usize) -> String {
    let s = clean(input);
    if s.width() <= width {
        return s;
    }
    if width <= 3 {
        return ".".repeat(width);
    }
    let keep = width - 3;
    let head = keep * 2 / 5;
    let tail = keep - head;
    let front = take_columns(s.chars(), head);
    let back: String = take_columns(s.chars().rev(), tail).chars().rev().collect();
    format!("{front}...{back}")
}

/// Takes characters until the next one would pass `width` columns.
fn take_columns(chars: impl Iterator<Item = char>, width: usize) -> String {
    let mut used = 0;
    let mut out = String::new();
    for c in chars {
        used += c.width().unwrap_or(0);
        if used > width {
            break;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_columns_never_splits_past_the_limit() {
        assert_eq!(take_columns("abcdef".chars(), 3), "abc");
        assert_eq!(take_columns("abc".chars(), 0), "");
        // A wide character that would straddle the limit is left out.
        assert_eq!(take_columns("a\u{4E16}b".chars(), 2), "a");
        assert_eq!(take_columns("".chars(), 5), "");
    }

    #[test]
    fn hostile_covers_every_range_edge() {
        for c in [
            '\0',
            '\x1b',
            '\n',
            '\t',
            '\u{7f}',
            '\u{9b}',
            '\u{AD}',
            '\u{200B}',
            '\u{200F}',
            '\u{2028}',
            '\u{202E}',
            '\u{2066}',
            '\u{2069}',
            '\u{FEFF}',
            '\u{E0041}',
        ] {
            assert!(is_hostile(c), "U+{:04X}", c as u32);
        }
        for c in [
            'a', ' ', '\\', '/', '\u{E9}', '\u{4E16}', '\u{2010}', '\u{2070}',
        ] {
            assert!(!is_hostile(c), "U+{:04X}", c as u32);
        }
    }
}
