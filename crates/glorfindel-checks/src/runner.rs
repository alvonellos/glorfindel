//! The only door to the operating system's commands, so tests can replace it.
//! 2026-12-31 (Claude): commands are fixed strings with no user data interpolated.
use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Longest any system query may take. A cold PowerShell start plus a large
/// scheduled-task list takes tens of seconds on slow disks.
const TIMEOUT: Duration = Duration::from_secs(120);

/// Runs a program and returns its standard output.
pub trait CommandRunner {
    /// `Err` carries a short reason suitable for the "not checked" list.
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String>;
}

/// Runs real processes.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        let out =
            run_limited(&resolve(program), args, TIMEOUT).map_err(|e| format!("{program}: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(format!(
                "{program} exited with {}: {}",
                out.status,
                err.lines().next().unwrap_or("").trim()
            ))
        }
    }
}

/// Like [`Command::output`], but kills the child after `limit`. The pipes are
/// drained on threads so a chatty child cannot fill them and stall.
fn run_limited(program: &str, args: &[&str], limit: Duration) -> Result<Output, String> {
    fn drain(pipe: Option<impl Read + Send + 'static>) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            let _ = send.send(bytes);
        });
        receive
    }
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let (out, err) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if started.elapsed() >= limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("gave up after {} seconds", limit.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // A grandchild may keep a pipe open, so the reads are bounded too.
    let wait = Duration::from_secs(5);
    Ok(Output {
        status,
        stdout: out
            .recv_timeout(wait)
            .map_err(|_| "output never finished")?,
        stderr: err.recv_timeout(wait).unwrap_or_default(),
    })
}

/// On Windows, system tools are addressed by full path so that a planted
/// `powershell.exe` in the working directory is never picked up.
fn resolve(program: &str) -> String {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        match program {
            "powershell" => {
                return format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
            }
            "powercfg" => return format!(r"{root}\System32\powercfg.exe"),
            "reg" => return format!(r"{root}\System32\reg.exe"),
            _ => {}
        }
    }
    program.to_string()
}

#[cfg(test)]
mod tests {
    use super::resolve;
    #[cfg(unix)]
    use super::run_limited;
    #[cfg(unix)]
    use std::time::Duration;

    #[cfg(unix)]
    #[test]
    fn a_hanging_program_is_killed() {
        let error = run_limited("sleep", &["30"], Duration::from_millis(100)).unwrap_err();
        assert!(error.contains("gave up"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn large_output_does_not_stall() {
        let out = run_limited(
            "head",
            &["-c", "1000000", "/dev/zero"],
            Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(out.stdout.len(), 1_000_000);
    }

    #[test]
    fn system_tools_are_pinned_on_windows_only() {
        for tool in ["powershell", "powercfg"] {
            let path = resolve(tool);
            assert_eq!(path.contains("System32"), cfg!(windows), "{path}");
        }
        assert_eq!(resolve("ss"), "ss");
    }
}
