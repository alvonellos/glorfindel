//! Refuse files the operating system vendor signed, wherever they are.
//!
//! 2026-12-31: path rules miss system files kept elsewhere (a copied
//! `cmd.exe`, a second Windows install, WinSxS on another drive). The check
//! asks the platform's own tool and **fails closed**: if it cannot answer, the
//! file is not touched. Linux has no per-file signatures, so only the path
//! rules apply there.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::protect::Platform;

/// Answers one question about a file.
pub trait TrustCheck {
    /// Whether the file carries a valid signature of the OS vendor.
    fn is_os_file(&self, path: &Path) -> io::Result<bool>;
}

/// `Get-AuthenticodeSignature` also covers catalog-signed files, which is how
/// most Windows binaries are signed. The path arrives in an environment
/// variable so that no file name can become script.
const WINDOWS_SCRIPT: &str = "$ErrorActionPreference = 'Stop'
$s = Get-AuthenticodeSignature -LiteralPath $env:GLORFINDEL_FILE
if ($s.Status -eq 'Valid' -and ($s.IsOSBinary -or
    $s.SignerCertificate.Subject -like 'CN=Microsoft Windows,*')) { 'os' } else { 'other' }";

/// The platform's signature tool.
#[derive(Debug, Clone)]
pub struct SystemTrust {
    platform: Platform,
    program: PathBuf,
}

impl SystemTrust {
    /// The tool for this machine, by absolute path so `PATH` cannot fake it.
    pub fn current() -> Self {
        let platform = Platform::current();
        let program = match platform {
            Platform::Windows => std::env::var_os("SystemRoot")
                .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
                .join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
            Platform::Mac => "/usr/bin/codesign".into(),
            Platform::Linux => PathBuf::new(),
        };
        Self { platform, program }
    }

    /// Use another program, for tests.
    pub fn with_program(platform: Platform, program: impl Into<PathBuf>) -> Self {
        Self {
            platform,
            program: program.into(),
        }
    }

    fn command(&self, path: &Path) -> Command {
        let mut cmd = Command::new(&self.program);
        if self.platform == Platform::Windows {
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", WINDOWS_SCRIPT])
                .env("GLORFINDEL_FILE", path)
                // Inherited from PowerShell 7 this stops 5.1 loading the cmdlet.
                .env_remove("PSModulePath");
        } else {
            // "anchor apple" is Apple's own software, not every developer's.
            cmd.args(["--verify", "--strict", "-R=anchor apple"])
                .arg(path);
        }
        cmd
    }
}

impl TrustCheck for SystemTrust {
    fn is_os_file(&self, path: &Path) -> io::Result<bool> {
        if self.platform == Platform::Linux {
            return Ok(false);
        }
        let out = self.command(path).output()?;
        let answer = match self.platform {
            Platform::Windows if out.status.success() => {
                match String::from_utf8_lossy(&out.stdout).trim() {
                    "os" => Some(true),
                    "other" => Some(false),
                    _ => None,
                }
            }
            Platform::Mac => match out.status.code() {
                Some(0) => Some(true),
                // 1: unsigned or broken signature. 3: signed, but not by Apple.
                Some(1 | 3) => Some(false),
                _ => None,
            },
            _ => None,
        };
        answer.ok_or_else(|| {
            io::Error::other(format!(
                "signature check gave no answer ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn args(c: &Command) -> Vec<String> {
        c.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn a_windows_file_name_never_reaches_the_script() {
        let evil = Path::new("x'; Remove-Item C:\\ -Recurse;'.exe");
        let cmd = SystemTrust::with_program(Platform::Windows, "ps").command(evil);
        assert!(!args(&cmd).iter().any(|a| a.contains("Remove-Item")));
        let env: Vec<_> = cmd.get_envs().collect();
        assert!(env.contains(&(OsStr::new("GLORFINDEL_FILE"), Some(evil.as_os_str()))));
        assert!(env.contains(&(OsStr::new("PSModulePath"), None)));
    }

    #[test]
    fn mac_asks_for_apples_own_anchor() {
        let cmd = SystemTrust::with_program(Platform::Mac, "codesign").command(Path::new("/a"));
        assert_eq!(
            args(&cmd),
            ["--verify", "--strict", "-R=anchor apple", "/a"]
        );
    }

    #[test]
    fn linux_has_no_signatures_and_runs_nothing() {
        let t = SystemTrust::with_program(Platform::Linux, "/does/not/exist");
        assert!(!t.is_os_file(Path::new("/x")).unwrap());
    }

    #[test]
    fn a_missing_tool_is_an_error_not_a_pass() {
        for p in [Platform::Windows, Platform::Mac] {
            let t = SystemTrust::with_program(p, "/does/not/exist");
            assert!(t.is_os_file(Path::new("/x")).is_err());
        }
    }

    #[test]
    fn current_platform_uses_an_absolute_tool() {
        let t = SystemTrust::current();
        assert!(t.platform == Platform::Linux || t.program.is_absolute());
    }

    #[cfg(unix)]
    fn answer(platform: Platform, body: &str) -> io::Result<bool> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("tool");
        std::fs::write(&tool, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let trust = SystemTrust::with_program(platform, tool);
        // A test starting a program at this very moment can hold the new script
        // open for a few milliseconds, and Linux then refuses to run it.
        for _ in 0..50 {
            match trust.is_os_file(Path::new("/x")) {
                Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                answer => return answer,
            }
        }
        panic!("the script stayed busy")
    }

    #[cfg(unix)]
    #[test]
    fn windows_answers_are_read_strictly() {
        assert!(answer(Platform::Windows, "echo os").unwrap());
        assert!(!answer(Platform::Windows, "echo other").unwrap());
        for unclear in ["true", "echo maybe", "echo os; exit 1"] {
            assert!(answer(Platform::Windows, unclear).is_err(), "{unclear}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn mac_exit_codes_are_read_strictly() {
        assert!(answer(Platform::Mac, "exit 0").unwrap());
        assert!(!answer(Platform::Mac, "exit 1").unwrap());
        assert!(!answer(Platform::Mac, "exit 3").unwrap());
        assert!(answer(Platform::Mac, "exit 2").is_err());
    }
}
