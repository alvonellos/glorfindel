//! SFTP through the system `sftp` program (built into Windows 10 and later).
//!
//! 2026-12-31: key authentication and `BatchMode` mean nothing can prompt, and
//! the host key must already be in `known_hosts`, so a stranger's server is
//! refused instead of trusted on first use.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::snapshot::{digest, snapshot_dir};
use crate::{Error, Upload};

/// An SFTP server reached with a key.
#[derive(Debug, Clone)]
pub struct SftpTarget {
    /// Host name or address.
    pub host: String,
    /// Usually 22.
    pub port: u16,
    /// Login name.
    pub user: String,
    /// Private key, or `None` for the ssh agent and default keys.
    pub key: Option<PathBuf>,
    /// Remote directory, `.` for the login directory.
    pub directory: String,
    /// Normally `sftp`.
    pub program: PathBuf,
}

impl SftpTarget {
    fn check(&self) -> Result<(), Error> {
        let word = |s: &str, extra: &str| {
            !s.is_empty()
                && !s.starts_with('-')
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
        };
        if !word(&self.host, ".-:") {
            return Err(Error::Invalid("sftp host"));
        }
        if !word(&self.user, "._-\\") {
            return Err(Error::Invalid("sftp user"));
        }
        if !word(&self.directory, "._-/") {
            return Err(Error::Invalid("sftp directory"));
        }
        Ok(())
    }

    /// Run one batch of commands, returning standard output.
    fn run(&self, batch: &str) -> Result<String, Error> {
        let mut cmd = Command::new(&self.program);
        cmd.args(["-b", "-", "-o", "BatchMode=yes", "-o"])
            .arg("StrictHostKeyChecking=yes")
            .arg("-P")
            .arg(self.port.to_string());
        if let Some(key) = &self.key {
            cmd.arg("-i").arg(key);
        }
        // `--` stops the destination being read as an option.
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut child = cmd
            .arg("--")
            .arg(format!("{}@{host}", self.user))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // A server that hangs up early is reported by the exit status.
            let _ = stdin.write_all(batch.as_bytes());
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(Error::Sftp(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// Quote a local path for a batch file.
fn quoted(path: &Path) -> Result<String, Error> {
    let s = path.to_str().ok_or(Error::Invalid("local path"))?;
    if s.contains(['"', '\n', '\r', '*', '?', '[']) {
        return Err(Error::Invalid("local path"));
    }
    // sftp treats a backslash as an escape, and Windows accepts `/`.
    Ok(format!("\"{}\"", s.replace('\\', "/")))
}

pub(crate) fn publish(target: &SftpTarget, files: &[Upload<'_>]) -> Result<(), Error> {
    target.check()?;
    let cd = format!("cd \"{}\"\n", target.directory);
    // A folder marks a running export, for the same reason as in `ftp.rs`.
    let lock = crate::lock_name(files);
    target
        .run(&format!("{cd}mkdir \"{lock}\"\n"))
        .map_err(|e| match e {
            Error::Sftp(why) => Error::Reserved {
                lock: lock.clone(),
                why,
            },
            other => other,
        })?;
    let result = publish_reserved(target, &cd, files);
    let _ = target.run(&format!("{cd}rmdir \"{lock}\"\n"));
    result
}

fn publish_reserved(target: &SftpTarget, cd: &str, files: &[Upload<'_>]) -> Result<(), Error> {
    let listing = target.run(&format!("{cd}ls -1\n"))?;
    for f in files {
        // `-b` echoes each command with a `sftp>` prefix; skip those lines.
        let taken = listing
            .lines()
            .filter(|l| !l.starts_with("sftp>"))
            .any(|l| l.trim().rsplit('/').next() == Some(f.name));
        if taken {
            return Err(Error::Exists(f.name.to_string()));
        }
    }
    let scratch = snapshot_dir()?;
    let result = (|| {
        for f in files {
            let partial = format!("{}.partial", f.name);
            let back = scratch.join(f.name);
            let local = quoted(f.local)?;
            target.run(&format!(
                "{cd}put {local} \"{partial}\"\nget \"{partial}\" {}\n",
                quoted(&back)?
            ))?;
            if digest(&mut fs::File::open(&back)?)? != digest(&mut fs::File::open(f.local)?)? {
                let _ = target.run(&format!("{cd}rm \"{partial}\"\n"));
                return Err(Error::Mismatch(f.name.to_string()));
            }
            target.run(&format!("{cd}rename \"{partial}\" \"{}\"\n", f.name))?;
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&scratch);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str, user: &str, directory: &str) -> SftpTarget {
        SftpTarget {
            host: host.into(),
            port: 22,
            user: user.into(),
            key: None,
            directory: directory.into(),
            program: "definitely-not-installed-sftp".into(),
        }
    }

    #[test]
    fn settings_that_could_inject_options_or_commands_are_refused() {
        for t in [
            target("-oProxyCommand=x", "a", "."),
            target("h", "-a", "."),
            target("h", "a", "x\"\nrm y"),
            target("h h", "a", "."),
            target("", "a", "."),
        ] {
            assert!(matches!(t.check(), Err(Error::Invalid(_))), "{t:?}");
        }
        target("fe80::1", r"DOM\user", "/srv/backups")
            .check()
            .unwrap();
    }

    #[test]
    fn a_missing_program_is_an_error() {
        assert!(matches!(
            publish(&target("h", "a", "."), &[]),
            Err(Error::Io(_))
        ));
    }

    #[test]
    fn local_paths_are_quoted_for_batch_files() {
        assert_eq!(quoted(Path::new(r"C:\a b\f")).unwrap(), "\"C:/a b/f\"");
        for bad in ["a\"b", "a*b", "a\nb"] {
            assert!(quoted(Path::new(bad)).is_err());
        }
    }
}
