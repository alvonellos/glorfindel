//! Local ClamAV scan. This reads file contents, so it takes a path, runs on
//! this machine and is deliberately *not* a [`super::Source`].

use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::Command;

use super::SourceError;
use crate::{Finding, SourceId, Verdict};

/// Runs the `clamscan` program.
#[derive(Debug, Clone)]
pub struct ClamScan {
    program: OsString,
}

impl Default for ClamScan {
    fn default() -> Self {
        ClamScan {
            program: "clamscan".into(),
        }
    }
}

impl ClamScan {
    /// Use a specific binary, e.g. `C:\Program Files\ClamAV\clamscan.exe`.
    pub fn at(program: impl Into<OsString>) -> Self {
        ClamScan {
            program: program.into(),
        }
    }

    /// Scan one file. No shell is involved, and `--` stops a file name that
    /// starts with `-` from being read as an option.
    pub fn scan(&self, file: &Path) -> Result<Finding, SourceError> {
        let output = Command::new(&self.program)
            .args(["--no-summary", "--stdout", "--"])
            .arg(file)
            .output()
            .map_err(|e: io::Error| SourceError::Transport(e.to_string()))?;
        interpret(
            output.status.code(),
            &String::from_utf8_lossy(&output.stdout),
        )
    }
}

/// clamscan exits 0 for nothing found, 1 for a detection, 2 for errors.
fn interpret(code: Option<i32>, stdout: &str) -> Result<Finding, SourceError> {
    let source = SourceId::ClamAv;
    match code {
        Some(0) => Ok(Finding::new(source, Verdict::NoDetections { engines: 1 })),
        Some(1) => Ok(Finding {
            label: stdout.lines().find_map(signature),
            ..Finding::new(
                source,
                Verdict::Malicious {
                    detections: 1,
                    engines: 1,
                },
            )
        }),
        other => Err(SourceError::Protocol(format!("clamscan exit {other:?}"))),
    }
}

/// Pull `Name` out of `/path: Name FOUND`. Paths may themselves contain `: `.
fn signature(line: &str) -> Option<String> {
    let rest = line.trim_end().strip_suffix(" FOUND")?;
    rest.rsplit_once(": ").map(|(_, name)| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes() {
        let clean = interpret(Some(0), "f: OK").unwrap();
        assert_eq!(clean.verdict, Verdict::NoDetections { engines: 1 });
        let bad = interpret(Some(1), "f: Eicar-Signature FOUND\n").unwrap();
        assert_eq!(bad.label.as_deref(), Some("Eicar-Signature"));
        for code in [Some(2), Some(127), None] {
            assert!(interpret(code, "").is_err());
        }
    }

    #[test]
    fn signature_survives_awkward_paths() {
        assert_eq!(
            signature("C:\\a: b\\f.exe: Win.Test FOUND\r").as_deref(),
            Some("Win.Test")
        );
        assert_eq!(signature("f: OK"), None);
    }

    #[test]
    fn missing_program_is_an_error() {
        let scan = ClamScan::at("definitely-not-installed-clamscan");
        assert!(matches!(
            scan.scan(Path::new("x")),
            Err(SourceError::Transport(_))
        ));
    }

    #[test]
    fn default_program_name() {
        assert_eq!(ClamScan::default().program, "clamscan");
    }
}
