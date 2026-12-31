//! Power plan (goal item 12): the one check that may change the machine.
//! 2026-12-31 (Claude): the old plan is written to disk before switching, and an
//! existing save is never overwritten, so `restore` always returns to the original.
use crate::report::{Finding, Severity};
use crate::runner::CommandRunner;
use std::io::Write;
use std::path::Path;

/// Windows' built-in High performance scheme.
pub const HIGH_PERFORMANCE: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
/// Ultimate Performance, present on some editions; also counts as good.
pub const ULTIMATE: &str = "e9a42b02-d5df-448d-aa00-03f14749eb61";
/// Windows' built-in Power saver scheme, which slows a scan badly.
pub const POWER_SAVER: &str = "a1841308-3541-4fab-bc81-f71556f20b4a";

/// Finds the GUID in `powercfg /getactivescheme` output, in any display language.
///
/// ```
/// use glorfindel_checks::power::{parse_scheme, HIGH_PERFORMANCE};
/// let line = format!("Power Scheme GUID: {HIGH_PERFORMANCE}  (High performance)");
/// assert_eq!(parse_scheme(&line).as_deref(), Some(HIGH_PERFORMANCE));
/// ```
pub fn parse_scheme(output: &str) -> Option<String> {
    output
        .split_whitespace()
        .find(|w| is_guid(w))
        .map(str::to_ascii_lowercase)
}

fn is_guid(word: &str) -> bool {
    word.len() == 36
        && word.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn active(runner: &dyn CommandRunner) -> Result<String, String> {
    let out = runner.run("powercfg", &["/getactivescheme"])?;
    parse_scheme(&out).ok_or_else(|| "could not read the active power plan".into())
}

/// Read-only check of the current plan.
pub fn check(runner: &dyn CommandRunner) -> Result<Finding, String> {
    let guid = active(runner)?;
    let good = guid == HIGH_PERFORMANCE || guid == ULTIMATE;
    Ok(if guid == POWER_SAVER {
        Finding::new(
            "power",
            Severity::Warn,
            "power plan",
            "Power saver is active; scans will be slow",
        )
        .action("Run glorfindel scan --boost, or choose another power plan")
    } else if good {
        Finding::new(
            "power",
            Severity::Info,
            "power plan",
            "high performance is active",
        )
    } else {
        Finding::new(
            "power",
            Severity::Review,
            "power plan",
            &format!("active plan is {guid}"),
        )
        .action("Run glorfindel scan --boost to use High performance while scanning")
    })
}

/// Switches to High performance, saving the previous GUID in `state`.
/// Returns what it did. Fails without changing anything if the save fails.
pub fn set_high_performance(runner: &dyn CommandRunner, state: &Path) -> Result<String, String> {
    let before = active(runner)?;
    if before == HIGH_PERFORMANCE || before == ULTIMATE {
        return Ok("already on a high performance plan; nothing changed".into());
    }
    let created = save_once(state, &before)?;
    // Modern Standby laptops often hide this plan; setactive then fails.
    if let Err(e) = runner.run("powercfg", &["/setactive", HIGH_PERFORMANCE]) {
        if created {
            let _ = std::fs::remove_file(state);
        }
        return Err(format!(
            "{e}. This PC may not offer High performance; set Settings > System > Power > Power mode to Best performance"
        ));
    }
    Ok(format!(
        "switched to High performance; previous plan {before} saved in {}",
        state.display()
    ))
}

/// Runs `work` on High performance and puts the old plan back afterwards. A plan
/// that cannot be changed is reported and the work runs anyway.
pub fn boosted<T>(
    runner: &dyn CommandRunner,
    state: &Path,
    log: &mut dyn Write,
    work: impl FnOnce() -> T,
) -> T {
    // A save left by an earlier `--set-high-performance` is the user's choice; keep it.
    let had_save = state.exists();
    match set_high_performance(runner, state) {
        Ok(message) => drop(writeln!(log, "power: {message}")),
        Err(e) => drop(writeln!(log, "power: {e}")),
    }
    let done = work();
    if !had_save && state.exists() {
        match restore(runner, state) {
            Ok(message) => drop(writeln!(log, "power: {message}")),
            Err(e) => drop(writeln!(log, "power: could not restore: {e}")),
        }
    }
    done
}

/// `create_new` makes "do not overwrite the original" atomic. Returns whether it was written.
fn save_once(state: &Path, guid: &str) -> Result<bool, String> {
    let fail = |e: std::io::Error| format!("cannot save the old plan to {}: {e}", state.display());
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(state)
    {
        Ok(mut file) => {
            file.write_all(guid.as_bytes()).map_err(fail)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(fail(e)),
    }
}

/// Puts the saved plan back and removes the save file.
pub fn restore(runner: &dyn CommandRunner, state: &Path) -> Result<String, String> {
    let saved = std::fs::read_to_string(state)
        .map_err(|e| format!("no saved plan at {}: {e}", state.display()))?;
    let saved = saved.trim();
    // The file is on disk and editable: only a bare GUID may reach the command line.
    if !is_guid(saved) {
        return Err("saved plan file does not hold a GUID; not running powercfg".into());
    }
    runner.run("powercfg", &["/setactive", saved])?;
    std::fs::remove_file(state).map_err(|e| e.to_string())?;
    Ok(format!("restored power plan {saved}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_shape_is_strict() {
        assert!(is_guid(HIGH_PERFORMANCE));
        assert!(!is_guid(&HIGH_PERFORMANCE.replace('-', "a")));
        assert!(!is_guid(&HIGH_PERFORMANCE[1..]));
        assert!(!is_guid(&HIGH_PERFORMANCE.replace('8', "g")));
    }

    #[test]
    fn saving_twice_keeps_the_first_value() {
        let path =
            std::env::temp_dir().join(format!("glorfindel-save-once-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert_eq!(save_once(&path, "first"), Ok(true));
        assert_eq!(save_once(&path, "second"), Ok(false));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");
        std::fs::remove_file(&path).unwrap();
    }
}
