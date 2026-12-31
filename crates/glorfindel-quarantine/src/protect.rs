//! Places the engine must never touch.
//!
//! 2026-12-31: the rule is a pure function of text and [`Platform`], so the
//! Windows rules are tested on Linux CI too. Temporary folders inside system
//! trees are carved out, because malware likes to hide there.

use std::path::{Path, PathBuf};

/// Which path rules apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// Case-insensitive, either slash, any drive letter.
    Windows,
    /// Case-insensitive system tree.
    Mac,
    /// Case-sensitive.
    Linux,
}

impl Platform {
    /// The platform this binary was built for.
    pub fn current() -> Self {
        if cfg!(windows) {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::Mac
        } else {
            Platform::Linux
        }
    }
}

/// Protected trees plus extra directories such as the vault.
#[derive(Debug, Clone)]
pub struct Protection {
    platform: Option<Platform>,
    extra: Vec<PathBuf>,
}

const WINDOWS: &[&str] = &[
    "/windows",
    "/program files/windows",
    "/program files (x86)/windows",
    "/programdata/microsoft/windows defender",
    "/boot",
    "/efi",
    "/recovery",
    "/system volume information",
];
const WINDOWS_OPEN: &[&str] = &["/windows/temp"];
const WINDOWS_FILES: &[&str] = &[
    "/bootmgr",
    "/pagefile.sys",
    "/hiberfil.sys",
    "/swapfile.sys",
];
const MAC: &[&str] = &["/system", "/usr", "/bin", "/sbin", "/private/etc", "/etc"];
const MAC_OPEN: &[&str] = &["/usr/local"];
const LINUX: &[&str] = &[
    "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/usr", "/boot", "/etc", "/proc",
    "/sys", "/dev",
];
const LINUX_OPEN: &[&str] = &["/usr/local", "/dev/shm"];

impl Protection {
    /// The rules for this machine.
    pub fn system() -> Self {
        Self::for_platform(Platform::current())
    }

    /// The rules for a named platform.
    pub fn for_platform(platform: Platform) -> Self {
        Self {
            platform: Some(platform),
            extra: Vec::new(),
        }
    }

    /// No system rules. For tests and analysis of mounted evidence drives.
    pub fn none() -> Self {
        Self {
            platform: None,
            extra: Vec::new(),
        }
    }

    /// Also protect this file or directory tree.
    pub fn and(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra.push(path.into());
        self
    }

    /// Whether `path`, already made absolute with links resolved, is off limits.
    pub fn is_protected(&self, path: &Path) -> bool {
        if self.extra.iter().any(|e| path.starts_with(e)) {
            return true;
        }
        let Some(platform) = self.platform else {
            return false;
        };
        let mut s = path.to_string_lossy().into_owned();
        if platform == Platform::Windows {
            s = s.replace('\\', "/").to_lowercase();
            // Strip the verbatim prefix that `canonicalize` adds, then the drive.
            if let Some(rest) = s.strip_prefix("//?/") {
                s = rest.to_string();
            }
            if s.as_bytes().get(1) == Some(&b':') {
                s = s[2..].to_string();
            }
            return WINDOWS_FILES.contains(&s.as_str())
                || under(&s, WINDOWS_OPEN).is_none() && under_prefix(&s, WINDOWS);
        }
        let (closed, open) = if platform == Platform::Mac {
            s = s.to_lowercase();
            (MAC, MAC_OPEN)
        } else {
            (LINUX, LINUX_OPEN)
        };
        under(&s, open).is_none() && under(&s, closed).is_some()
    }
}

/// The first root that contains `s` as a whole path component.
fn under<'a>(s: &str, roots: &[&'a str]) -> Option<&'a str> {
    roots.iter().copied().find(|r| {
        s.strip_prefix(r)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Windows roots such as `program files/windows` also cover
/// `program files/windows nt`, so they match as prefixes.
fn under_prefix(s: &str, roots: &[&str]) -> bool {
    under(s, roots).is_some()
        || roots
            .iter()
            .any(|r| r.ends_with("/windows") && r.len() > "/windows".len() && s.starts_with(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(p: Platform, yes: &[&str], no: &[&str]) {
        let rules = Protection::for_platform(p);
        for path in yes {
            assert!(rules.is_protected(Path::new(path)), "{path} should be safe");
        }
        for path in no {
            assert!(
                !rules.is_protected(Path::new(path)),
                "{path} should be open"
            );
        }
    }

    #[test]
    fn windows_rules() {
        check(
            Platform::Windows,
            &[
                r"C:\Windows\System32\ntoskrnl.exe",
                r"\\?\C:\WINDOWS\explorer.exe",
                r"d:/windows/notepad.exe",
                r"C:\Program Files\Windows Defender\x.dll",
                r"C:\bootmgr",
                r"C:\EFI\Boot\bootx64.efi",
            ],
            &[
                r"C:\Windows\Temp\dropper.exe",
                r"C:\Users\a\Downloads\x.exe",
                r"C:\WindowsOld\x.exe",
                r"C:\Program Files\Vendor\x.exe",
            ],
        );
    }

    #[test]
    fn linux_rules() {
        check(
            Platform::Linux,
            &[
                "/bin/sh",
                "/usr/lib/libc.so",
                "/etc/passwd",
                "/boot/vmlinuz",
            ],
            &[
                "/usr/local/bin/x",
                "/home/a/x",
                "/tmp/x",
                "/binary/x",
                "/dev/shm/x",
            ],
        );
    }

    #[test]
    fn mac_rules() {
        check(
            Platform::Mac,
            &["/System/Library/x", "/usr/bin/true", "/private/etc/hosts"],
            &["/usr/local/bin/x", "/Users/a/Library/LaunchAgents/x.plist"],
        );
    }

    #[test]
    fn extra_paths_are_protected_even_without_system_rules() {
        let rules = Protection::none().and("/data/vault");
        assert!(rules.is_protected(Path::new("/data/vault/1.quarantine")));
        assert!(!rules.is_protected(Path::new("/bin/sh")));
    }

    #[test]
    fn current_platform_protects_something() {
        let sample = if cfg!(windows) {
            r"C:\Windows\a"
        } else if cfg!(target_os = "macos") {
            "/System/a"
        } else {
            "/bin/a"
        };
        assert!(Protection::system().is_protected(Path::new(sample)));
    }
}
