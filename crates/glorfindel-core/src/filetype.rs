//! File type detection from contents, and how that compares with the name.
//!
//! NOTE(2026-12-31, Claude): extensions and MIME types are risk hints, never
//! verdicts. Malware can use any extension.

use std::path::Path;

/// How many leading bytes [`detect`] wants to see.
pub const SNIFF_BYTES: usize = 8192;

/// Name the MIME type of a file from its first bytes.
///
/// ```
/// use glorfindel_core::filetype::detect;
/// assert_eq!(detect(b"%PDF-1.7"), "application/pdf");
/// assert_eq!(detect(b"plain words\n"), "text/plain");
/// assert_eq!(detect(&[0, 1, 2, 3]), "application/octet-stream");
/// ```
pub fn detect(head: &[u8]) -> &'static str {
    if head.is_empty() {
        return "inode/x-empty";
    }
    if let Some(kind) = infer::get(head) {
        return kind.mime_type();
    }
    if head.starts_with(b"#!") {
        return "text/x-shellscript";
    }
    let utf16 = head.starts_with(&[0xff, 0xfe]) || head.starts_with(&[0xfe, 0xff]);
    if utf16 || looks_like_text(head) {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn looks_like_text(head: &[u8]) -> bool {
    let valid = match std::str::from_utf8(head) {
        Ok(_) => true,
        // A multi-byte character may be cut off at the end of the sample.
        Err(e) => e.error_len().is_none() && e.valid_up_to() > 0,
    };
    valid
        && !head
            .iter()
            .any(|b| *b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b))
}

/// Whether a file name's extension means the system would run it.
///
/// ```
/// use std::path::Path;
/// use glorfindel_core::filetype::runs_by_name;
/// assert!(runs_by_name(Path::new("Setup.EXE")));
/// assert!(!runs_by_name(Path::new("notes.txt")));
/// ```
pub fn runs_by_name(path: &Path) -> bool {
    // Started from the list in the owner's pdk scanner, then extended with the
    // installers, shortcuts and scripts that Windows, Linux and macOS will run.
    const RUNNABLE: &[&str] = &[
        "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "msi", "msix", "msp", "ps1",
        "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "url", "reg",
        "jar", "py", "pyw", "sh", "so", "dylib", "command", "pkg", "deb", "rpm", "appimage", "xll",
    ];
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| RUNNABLE.contains(&e.to_ascii_lowercase().as_str()))
}

/// Whether the contents are a program, whatever the file is called.
///
/// ```
/// use glorfindel_core::filetype::is_program;
/// assert!(is_program("application/x-executable"));
/// assert!(!is_program("image/png"));
/// ```
pub fn is_program(mime: &str) -> bool {
    matches!(
        mime,
        "application/vnd.microsoft.portable-executable"
            | "application/x-executable"
            | "application/x-mach-binary"
            | "text/x-shellscript"
    )
}

/// Whether the file is a program or script, and so worth asking a scanner about.
///
/// Contents and name are both considered, because a PowerShell script is plain
/// text and only its name gives it away.
///
/// NOTE(2026-12-31, owner's request): only scripts and executables are looked
/// up. Documents and pictures would use up the daily allowance.
///
/// ```
/// use std::path::Path;
/// use glorfindel_core::filetype::worth_looking_up;
/// assert!(worth_looking_up(Path::new("update.ps1"), "text/plain"));
/// assert!(!worth_looking_up(Path::new("holiday.jpg"), "image/jpeg"));
/// ```
pub fn worth_looking_up(path: &Path, mime: &str) -> bool {
    mime != "inode/x-empty" && (is_program(mime) || runs_by_name(path))
}

/// Whether a program is hiding behind a harmless-looking name such as
/// `invoice.pdf`.
///
/// Files with no extension are not flagged, since that is normal on Linux and
/// macOS.
///
/// ```
/// use std::path::Path;
/// use glorfindel_core::filetype::disguised;
/// let program = "application/vnd.microsoft.portable-executable";
/// assert!(disguised(Path::new("invoice.pdf"), program));
/// assert!(!disguised(Path::new("invoice.exe"), program));
/// ```
pub fn disguised(path: &Path, mime: &str) -> bool {
    const INNOCENT: &[&str] = &[
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg",
        "png", "gif", "bmp", "webp", "svg", "mp3", "mp4", "avi", "mov", "mkv", "wav", "htm",
        "html", "zip", "rar", "7z",
    ];
    is_program(mime)
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| INNOCENT.contains(&e.to_ascii_lowercase().as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_are_recognised_on_every_platform() {
        let mut pe = vec![0u8; 256];
        pe[..2].copy_from_slice(b"MZ");
        assert!(is_program(detect(&pe)), "Windows: {}", detect(&pe));
        let mut elf = vec![0u8; 256];
        elf[..5].copy_from_slice(b"\x7fELF\x02");
        assert!(is_program(detect(&elf)), "Linux: {}", detect(&elf));
        let mut mach = vec![0u8; 256];
        mach[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        assert!(is_program(detect(&mach)), "macOS: {}", detect(&mach));
        assert!(is_program(detect(b"#!/bin/sh\necho hi\n")));
    }

    #[test]
    fn text_and_binary_are_told_apart() {
        assert_eq!(detect(b""), "inode/x-empty");
        assert_eq!(detect("naïve café".as_bytes()), "text/plain");
        assert_eq!(detect(&"é".as_bytes()[..1]), "application/octet-stream");
        assert_eq!(
            detect(&"aé".as_bytes()[..2]),
            "text/plain",
            "cut mid-letter"
        );
        assert_eq!(detect(b"a\xffb"), "application/octet-stream");
        assert_eq!(detect(b"\xff\xfeh\0i\0"), "text/plain", "UTF-16");
        assert_eq!(detect(b"word\0word"), "application/octet-stream");
    }

    #[test]
    fn names_without_an_extension_are_not_judged() {
        let program = "application/x-executable";
        assert!(!disguised(Path::new("ls"), program));
        assert!(!runs_by_name(Path::new("ls")));
        assert!(disguised(Path::new("holiday.JPG"), program));
        assert!(!disguised(Path::new("holiday.jpg"), "image/jpeg"));
    }
}
