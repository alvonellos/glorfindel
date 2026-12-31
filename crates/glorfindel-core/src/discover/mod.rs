//! Finding what to scan first: running programs, things that start by
//! themselves, and desktop shortcuts.
//!
//! NOTE(2026-12-31, Claude): from the owner's rules 9 and 15. Reading the
//! places is separate from understanding their contents, so the parsing for
//! every platform is tested on every platform.

mod parse;
#[cfg(windows)]
mod registry;

use crate::paths;
use crate::priority::Tier;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Where to look for startup items and shortcuts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Places {
    /// Folders whose entries run at login: Startup folders and autostart.
    pub startup: Vec<PathBuf>,
    /// Windows scheduled tasks, one XML file each, in nested folders.
    pub tasks: Vec<PathBuf>,
    /// systemd unit folders.
    pub units: Vec<PathBuf>,
    /// Cron tables, or folders of them.
    pub cron: Vec<PathBuf>,
    /// macOS LaunchAgents and LaunchDaemons.
    pub launchd: Vec<PathBuf>,
    /// Desktop folders.
    pub desktops: Vec<PathBuf>,
}

impl Places {
    /// The usual places on this computer.
    pub fn current() -> Self {
        let home = std::env::home_dir().unwrap_or_default();
        let env = |name: &str| std::env::var_os(name).map(PathBuf::from);
        if cfg!(windows) {
            Self::windows(&home, &env)
        } else if cfg!(target_os = "macos") {
            Self::macos(&home)
        } else {
            Self::linux(&home)
        }
    }

    fn windows(home: &Path, env: &dyn Fn(&str) -> Option<PathBuf>) -> Self {
        const START: &str = "Microsoft/Windows/Start Menu/Programs/StartUp";
        let join = |name: &str, rest: &str| env(name).map(|base| base.join(rest));
        Self {
            startup: [join("APPDATA", START), join("ProgramData", START)]
                .into_iter()
                .flatten()
                .collect(),
            tasks: join("SystemRoot", "System32/Tasks").into_iter().collect(),
            desktops: [
                Some(home.join("Desktop")),
                // OneDrive often moves the desktop here.
                join("OneDrive", "Desktop"),
                join("PUBLIC", "Desktop"),
            ]
            .into_iter()
            .flatten()
            .collect(),
            ..Self::default()
        }
    }

    fn linux(home: &Path) -> Self {
        Self {
            startup: vec![home.join(".config/autostart"), "/etc/xdg/autostart".into()],
            units: vec![
                "/etc/systemd/system".into(),
                "/usr/lib/systemd/system".into(),
                "/etc/systemd/user".into(),
                home.join(".config/systemd/user"),
            ],
            cron: ["/etc/crontab", "/etc/cron.d", "/var/spool/cron/crontabs"]
                .map(PathBuf::from)
                .into(),
            desktops: vec![home.join("Desktop")],
            ..Self::default()
        }
    }

    fn macos(home: &Path) -> Self {
        // The owner's list, with the usual system-wide locations.
        Self {
            launchd: vec![
                home.join("Library/LaunchAgents"),
                "/Library/LaunchAgents".into(),
                "/Library/LaunchDaemons".into(),
            ],
            cron: vec!["/etc/crontab".into(), "/usr/lib/cron/tabs".into()],
            desktops: vec![home.join("Desktop")],
            ..Self::default()
        }
    }
}

/// Urgent files with the reason they are urgent, without duplicates. The most
/// urgent reason wins.
///
/// This is best effort. Whatever is missed here is still found by walking the
/// folders, only later.
pub fn urgent_files(places: &Places) -> Vec<(PathBuf, Tier)> {
    let mut found: HashMap<PathBuf, Tier> = HashMap::new();
    let all = running()
        .into_iter()
        .map(|path| (path, Tier::Running))
        .chain(
            startup(places)
                .into_iter()
                .map(|path| (path, Tier::Startup)),
        )
        .chain(
            shortcuts(places)
                .into_iter()
                .map(|path| (path, Tier::Shortcut)),
        );
    for (path, tier) in all {
        let Ok(path) = paths::tidy(&path) else {
            continue;
        };
        if path.is_file() {
            found
                .entry(path)
                .and_modify(|known| *known = tier.min(*known))
                .or_insert(tier);
        }
    }
    let mut found: Vec<_> = found.into_iter().collect();
    found.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    found
}

/// The program files of all running processes that this user may see.
pub fn running() -> Vec<PathBuf> {
    // Best effort, like everything here. See `urgent_files`.
    let Ok(mut system) = System::new() else {
        return Vec::new();
    };
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    system
        .processes()
        .values()
        .filter_map(|process| process.exe())
        .filter(|path| path.is_absolute())
        .map(Path::to_owned)
        .collect()
}

/// Finds the commands in one kind of startup entry.
type Understand = fn(&[u8]) -> Vec<String>;

/// Files that start by themselves, plus the entries that start them.
fn startup(places: &Places) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for file in places.startup.iter().flat_map(|folder| files_in(folder, 0)) {
        found.extend(shortcut_target(&file));
        found.push(file);
    }
    let sources: [(&[PathBuf], usize, Understand); 4] = [
        (&places.tasks, 8, parse::task),
        (&places.units, 1, parse::unit),
        (&places.cron, 0, parse::cron),
        (&places.launchd, 0, parse::launchd),
    ];
    for (folders, depth, understand) in sources {
        for file in folders.iter().flat_map(|folder| files_in(folder, depth)) {
            let commands = read_small(&file).map(|bytes| understand(&bytes));
            found.extend(
                commands
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|c| resolve(c)),
            );
        }
    }
    #[cfg(windows)]
    found.extend(registry::commands().iter().filter_map(|c| resolve(c)));
    found
}

/// What the shortcuts on the desktops point to, plus programs lying there.
fn shortcuts(places: &Places) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for file in places
        .desktops
        .iter()
        .flat_map(|folder| files_in(folder, 0))
    {
        if let Some(target) = shortcut_target(&file) {
            found.push(target);
        } else if crate::filetype::runs_by_name(&file) {
            found.push(file);
        }
    }
    found
}

/// Where a Windows `.lnk`, a Linux `.desktop` file or a link leads.
fn shortcut_target(file: &Path) -> Option<PathBuf> {
    match file.extension().and_then(OsStr::to_str) {
        Some(e) if e.eq_ignore_ascii_case("lnk") => {
            let file = file.to_owned();
            // A hostile shortcut must not be able to stop the whole scan.
            let target = std::panic::catch_unwind(move || {
                lnk::ShellLink::open(file, lnk::encoding::WINDOWS_1252)
                    .ok()
                    .and_then(|link| link.link_target())
            });
            target
                .ok()
                .flatten()
                .and_then(|t| resolve(&format!("\"{t}\"")))
        }
        Some("desktop") => {
            let commands = parse::desktop(&read_small(file)?);
            commands.iter().find_map(|c| resolve(c))
        }
        _ if file.is_symlink() => file.canonicalize().ok(),
        _ => None,
    }
}

/// Turn a command line into the program file it starts.
fn resolve(command: &str) -> Option<PathBuf> {
    let command = parse::expand(command, &|name| std::env::var(name).ok());
    parse::program_candidates(&command)
        .into_iter()
        .find_map(|candidate| locate(&candidate))
}

/// Find a program given as a full path or by name only.
fn locate(name: &str) -> Option<PathBuf> {
    let path = Path::new(name);
    if path.is_absolute() {
        return path.is_file().then(|| path.to_owned());
    }
    if path.components().count() != 1 {
        return None;
    }
    let search = std::env::var_os("PATH")?;
    std::env::split_paths(&search)
        .map(|folder| folder.join(path))
        .find(|full| full.is_absolute() && full.is_file())
}

/// Files in a folder, going `depth` folders further down. A path that is itself
/// a file is returned as it is. Anything unreadable is left out.
fn files_in(folder: &Path, depth: usize) -> Vec<PathBuf> {
    if folder.is_file() {
        return vec![folder.to_owned()];
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if depth > 0 {
                found.extend(files_in(&path, depth - 1));
            }
        } else {
            found.push(path);
        }
    }
    found
}

/// Read a settings file, unless it is suspiciously large.
fn read_small(path: &Path) -> Option<Vec<u8>> {
    const LIMIT: u64 = 1024 * 1024;
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > LIMIT {
        return None;
    }
    fs::read(path).ok()
}

#[cfg(test)]
mod tests;
