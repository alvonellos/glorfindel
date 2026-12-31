//! `audit`, `browser-guard` and `scan --boost`: the command line for `glorfindel-checks`.
//! 2026-12-31 (Claude, for alvonellos).

use crate::say;
use glorfindel_checks::collect::{self, Os, Roots};
use glorfindel_checks::runner::{CommandRunner, SystemRunner};
use glorfindel_checks::{guard, power};
use glorfindel_core::Error;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The machine being looked at.
fn roots() -> Result<Roots, Error> {
    let os = Os::current();
    let home = std::env::home_dir().ok_or_else(|| Error::Config("no home folder found".into()))?;
    let system = if os == Os::Windows {
        PathBuf::from(std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()) + "\\")
    } else {
        PathBuf::from("/")
    };
    Ok(Roots { os, home, system })
}

/// One extension id per line; `#` starts a comment.
fn read_ids(path: Option<&Path>) -> Result<Vec<String>, Error> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text = std::fs::read_to_string(path).map_err(|e| Error::io("known-bad list", e))?;
    Ok(text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Read-only report of what on this machine needs a person. Exit code 1 when
/// something does, so that a script can tell.
pub(crate) fn audit(
    json: bool,
    known_bad: Option<&Path>,
    out: &mut dyn Write,
) -> Result<u8, Error> {
    audit_with(&roots()?, &SystemRunner, json, known_bad, out)
}

/// `audit`, with the computer and the way commands are run passed in, so that
/// tests never look at the real computer.
fn audit_with(
    roots: &Roots,
    runner: &dyn CommandRunner,
    json: bool,
    known_bad: Option<&Path>,
    out: &mut dyn Write,
) -> Result<u8, Error> {
    let report = collect::all(roots, runner, &read_ids(known_bad)?);
    let text = if json {
        serde_json::to_string_pretty(&report)
            .map_err(|e| Error::io("report", io::Error::other(e)))?
    } else {
        report.to_markdown()
    };
    say(out, format_args!("{}", text.trim_end())).map_err(|e| Error::io("output", e))?;
    Ok(u8::from(!report.after_actions().is_empty()))
}

/// Shows, applies or undoes the Browser Guard policy. Nothing changes without `--apply` or `--undo`.
pub(crate) fn browser_guard(
    apply: bool,
    undo: bool,
    data: &Path,
    out: &mut dyn Write,
) -> Result<u8, Error> {
    guard_with(&roots()?, &SystemRunner, apply, undo, data, out)
}

fn guard_with(
    roots: &Roots,
    runner: &dyn CommandRunner,
    apply: bool,
    undo: bool,
    data: &Path,
    out: &mut dyn Write,
) -> Result<u8, Error> {
    let targets = guard::plan(roots);
    let journal = data.join("browser-guard.journal");
    let mut failed = false;
    let mut lines = Vec::new();
    if apply {
        std::fs::create_dir_all(data).map_err(|e| Error::io("data folder", e))?;
        for (name, outcome) in guard::apply(runner, &targets, &journal).map_err(Error::Config)? {
            lines.push(match outcome {
                Ok(guard::Outcome::Added) => format!("{name}: added"),
                Ok(guard::Outcome::AlreadyThere) => format!("{name}: already set, left alone"),
                Ok(guard::Outcome::Manual(how)) => format!("{name}: by hand: {how}"),
                Err(e) => {
                    failed = true;
                    format!("{name}: failed: {e}")
                }
            });
        }
    } else if undo {
        lines = guard::undo(runner, &targets, &journal).map_err(Error::Config)?;
        // Anything still journalled could not be removed.
        failed = journal.exists();
        if lines.is_empty() {
            lines.push("nothing was added by glorfindel".into());
        }
    } else {
        for t in &targets {
            let what = match &t.method {
                guard::Method::Registry { key, data } => format!("registry {key} = {data}"),
                guard::Method::OwnFile { path, .. } => format!("write {}", path.display()),
                guard::Method::FirefoxPolicy { path } => format!("edit {}", path.display()),
                guard::Method::Manual(how) => (*how).to_string(),
            };
            lines.push(format!("{}: {what} ({})", t.name, t.note));
        }
        lines.push("Nothing was changed. Add --apply to do it, or --undo to take it out.".into());
    }
    for line in lines {
        say(out, format_args!("{line}")).map_err(|e| Error::io("output", e))?;
    }
    Ok(if failed { 2 } else { 0 })
}

/// Runs a scan, on High performance if asked. Without `--boost` it only warns.
pub(crate) fn scanning<T>(
    boost: bool,
    data: &Path,
    log: &mut dyn Write,
    work: impl FnOnce(&mut dyn Write) -> T,
) -> T {
    if boost && cfg!(windows) && std::fs::create_dir_all(data).is_ok() {
        // The plan messages are collected first because `work` also needs the log.
        let mut notes = Vec::new();
        let done = power::boosted(&SystemRunner, &data.join("power-plan"), &mut notes, || {
            work(log)
        });
        let _ = log.write_all(&notes);
        return done;
    }
    if cfg!(windows)
        && let Ok(found) = power::check(&SystemRunner)
        && found.severity == glorfindel_checks::report::Severity::Warn
    {
        let _ = writeln!(log, "power: {} (use --boost)", found.detail);
    }
    work(log)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Recorder(RefCell<Vec<String>>);

    impl CommandRunner for Recorder {
        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            self.0
                .borrow_mut()
                .push(format!("{program} {}", args.join(" ")));
            Ok(String::new())
        }
    }

    fn sandbox() -> (tempfile::TempDir, Roots) {
        let dir = tempfile::tempdir().unwrap();
        let roots = Roots {
            os: Os::Linux,
            home: dir.path().join("home"),
            system: dir.path().join("sys"),
        };
        (dir, roots)
    }

    fn run(roots: &Roots, data: &Path, apply: bool, undo: bool) -> (u8, String) {
        let mut out = Vec::new();
        let code = guard_with(roots, &Recorder::default(), apply, undo, data, &mut out).unwrap();
        (code, String::from_utf8(out).unwrap())
    }

    #[test]
    fn the_default_only_describes() {
        let (dir, roots) = sandbox();
        let (code, text) = run(&roots, &dir.path().join("data"), false, false);
        assert_eq!(code, 0);
        assert!(text.contains("Nothing was changed"), "{text}");
        assert!(!roots.system.exists() && !dir.path().join("data").exists());
    }

    #[test]
    fn apply_then_undo() {
        let (dir, roots) = sandbox();
        let data = dir.path().join("data");
        let (code, text) = run(&roots, &data, true, false);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("Firefox: added"));
        let (code, text) = run(&roots, &data, false, true);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("Firefox: removed"));
        let (_, text) = run(&roots, &data, false, true);
        assert!(text.contains("nothing was added"));
    }

    /// Every command fails, as it does without administrator rights.
    struct Refused;

    impl CommandRunner for Refused {
        fn run(&self, _: &str, _: &[&str]) -> Result<String, String> {
            Err("access denied".into())
        }
    }

    #[test]
    fn every_system_describes_its_own_changes() {
        let (dir, mut roots) = sandbox();
        for (os, expected) in [(Os::Windows, "registry HKLM"), (Os::Mac, "Safari: ")] {
            roots.os = os;
            let (code, text) = run(&roots, &dir.path().join("data"), false, false);
            assert_eq!(code, 0);
            assert!(text.contains(expected), "{text}");
        }
        assert!(!dir.path().join("data").exists());
    }

    #[test]
    fn a_refused_change_is_reported_as_a_failure() {
        let (dir, mut roots) = sandbox();
        roots.os = Os::Windows;
        let mut out = Vec::new();
        let data = dir.path().join("data");
        let code = guard_with(&roots, &Refused, true, false, &data, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(code, 2, "{text}");
        assert!(text.contains("Chrome: failed: "), "{text}");
        assert!(text.contains("Opera: by hand: "), "{text}");
    }

    #[test]
    fn changes_already_made_are_left_alone() {
        let (dir, roots) = sandbox();
        run(&roots, &dir.path().join("first"), true, false);
        let (code, text) = run(&roots, &dir.path().join("second"), true, false);
        assert_eq!(code, 0);
        assert!(text.contains("already set, left alone"), "{text}");
    }

    #[test]
    fn audit_reports_as_text_or_json() {
        let (_dir, roots) = sandbox();
        let audit = |json| {
            let mut out = Vec::new();
            let code = audit_with(&roots, &Refused, json, None, &mut out).unwrap();
            (code, String::from_utf8(out).unwrap())
        };
        let (code, text) = audit(false);
        assert!(text.contains("access denied"), "{text}");
        let (same, json) = audit(true);
        assert_eq!(code, same);
        assert!(serde_json::from_str::<serde_json::Value>(&json).is_ok());
    }

    #[test]
    fn a_missing_known_bad_list_stops_the_audit() {
        let (dir, roots) = sandbox();
        let missing = dir.path().join("missing");
        let result = audit_with(&roots, &Refused, false, Some(&missing), &mut Vec::new());
        assert!(result.is_err());
        assert!(roots.home.is_absolute() && super::roots().unwrap().home.is_absolute());
    }

    #[test]
    fn known_bad_ids_skip_comments_and_blank_lines() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bad.txt");
        std::fs::write(&file, "# list\n\n abc # why\ndef\n").unwrap();
        assert_eq!(read_ids(Some(&file)).unwrap(), ["abc", "def"]);
        assert!(read_ids(None).unwrap().is_empty());
        assert!(read_ids(Some(&dir.path().join("missing"))).is_err());
    }

    #[test]
    fn scanning_without_boost_runs_the_work() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Vec::new();
        assert_eq!(scanning(false, dir.path(), &mut log, |_| 5), 5);
    }
}
