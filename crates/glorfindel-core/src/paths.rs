//! Lossless paths as text.
//!
//! NOTE(2026-12-31, Claude): file names are not always valid Unicode. Dropping
//! or mangling those files would give malware an easy place to hide, so the odd
//! ones are stored as hex behind a marker that no absolute path can start with.

use crate::hashing::{hex, unhex};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const MARKER: &str = "\u{1}raw:";

/// Turn a path into text that [`decode`] turns back into exactly the same path.
///
/// ```
/// use std::path::Path;
/// use glorfindel_core::paths::{decode, encode};
/// let path = Path::new("/home/é/file.txt");
/// assert_eq!(encode(path), "/home/é/file.txt");
/// assert_eq!(decode(&encode(path)), path);
/// ```
pub fn encode(path: &Path) -> String {
    match path.to_str() {
        Some(text) if !text.starts_with(MARKER) => text.to_owned(),
        _ => format!("{MARKER}{}", hex(&raw(path))),
    }
}

/// The reverse of [`encode`].
pub fn decode(text: &str) -> PathBuf {
    text.strip_prefix(MARKER)
        .and_then(unhex)
        .and_then(unraw)
        .map_or_else(|| PathBuf::from(text), PathBuf::from)
}

/// The one true location of a file or folder: absolute, with links followed.
///
/// Windows answers with a `\\?\` prefix that ordinary paths don't have. It is
/// removed, so that the same file is never recorded under two names.
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let tidy = glorfindel_core::paths::tidy(dir.path()).unwrap();
/// assert!(tidy.is_absolute());
/// ```
pub fn tidy(path: &Path) -> std::io::Result<PathBuf> {
    Ok(plain(path.canonicalize()?))
}

fn plain(path: PathBuf) -> PathBuf {
    match path.to_str() {
        Some(text) => PathBuf::from(plain_text(text)),
        None => path,
    }
}

fn plain_text(text: &str) -> String {
    if let Some(share) = text.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{share}");
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_owned(),
        _ => text.to_owned(),
    }
}

/// A readable form for screens. Control characters are escaped, so that a file
/// name can't send commands to the terminal.
///
/// ```
/// use glorfindel_core::paths::display;
/// assert_eq!(display("/tmp/a\u{1b}[2Jb"), "/tmp/a\\u{1b}[2Jb");
/// ```
pub fn display(text: &str) -> String {
    let decoded = decode(text);
    let mut out = String::new();
    for c in decoded.to_string_lossy().chars() {
        // The second group reorders text, which can disguise "exe.gpj" as "jpg".
        if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(unix)]
fn raw(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(unix)]
fn unraw(bytes: Vec<u8>) -> Option<OsString> {
    use std::os::unix::ffi::OsStringExt;
    Some(OsString::from_vec(bytes))
}

#[cfg(windows)]
fn raw(path: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[cfg(windows)]
fn unraw(bytes: Vec<u8>) -> Option<OsString> {
    use std::os::windows::ffi::OsStringExt;
    let wide: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    Some(OsString::from_wide(&wide))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn odd_name() -> OsString {
        unraw(b"/tmp/bad\xff\xfename".to_vec()).unwrap()
    }

    #[cfg(windows)]
    fn odd_name() -> OsString {
        // An unpaired surrogate, which NTFS allows and Unicode does not.
        unraw(vec![b'C', 0, b':', 0, b'\\', 0, 0x00, 0xd8, b'x', 0]).unwrap()
    }

    #[test]
    fn invalid_unicode_survives_the_round_trip() {
        let path = PathBuf::from(odd_name());
        assert!(path.to_str().is_none());
        let text = encode(&path);
        assert!(text.starts_with(MARKER));
        assert_eq!(decode(&text), path);
        assert!(display(&text).contains('\u{fffd}'));
    }

    #[test]
    fn a_name_that_imitates_the_marker_is_not_misread() {
        let path = Path::new("\u{1}raw:6162");
        assert_eq!(decode(&encode(path)), path);
    }

    #[test]
    fn windows_prefixes_are_removed_only_where_that_is_safe() {
        for (from, to) in [
            (r"\\?\C:\a", r"C:\a"),
            (r"\\?\UNC\server\share", r"\\server\share"),
            (r"\\?\Volume{1}\a", r"\\?\Volume{1}\a"),
            ("/usr/bin", "/usr/bin"),
        ] {
            assert_eq!(plain_text(from), to);
        }
        assert_eq!(plain(PathBuf::from(odd_name())), PathBuf::from(odd_name()));
        assert!(tidy(Path::new("/no/such/thing")).is_err());
    }

    #[test]
    fn damaged_hex_is_kept_as_it_is() {
        assert_eq!(decode("\u{1}raw:zz"), Path::new("\u{1}raw:zz"));
    }

    #[test]
    fn direction_tricks_are_shown() {
        assert_eq!(display("x\u{202e}gpj.exe"), "x\\u{202e}gpj.exe");
    }
}
