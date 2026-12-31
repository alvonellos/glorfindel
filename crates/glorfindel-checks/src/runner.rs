//! The only door to the operating system's commands, so tests can replace it.
//! 2026-12-31 (Claude): commands are fixed strings with no user data interpolated.
use std::process::Command;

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
        let out = Command::new(resolve(program))
            .args(args)
            .output()
            .map_err(|e| format!("{program}: {e}"))?;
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
            _ => {}
        }
    }
    program.to_string()
}

#[cfg(test)]
mod tests {
    use super::resolve;

    #[test]
    fn system_tools_are_pinned_on_windows_only() {
        for tool in ["powershell", "powercfg"] {
            let path = resolve(tool);
            assert_eq!(path.contains("System32"), cfg!(windows), "{path}");
        }
        assert_eq!(resolve("ss"), "ss");
    }
}
