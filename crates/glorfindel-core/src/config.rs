//! Settings, read from a TOML file.
//!
//! NOTE(2026-12-31, Claude): unknown settings are an error. A misspelt
//! exclusion that is silently ignored would be worse than a refusal to start.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Everything the user can change.
///
/// ```
/// use glorfindel_core::config::Config;
/// let config = Config::parse("workers = 2").unwrap();
/// assert_eq!(config.workers, 2);
/// assert!(Config::parse("wrokers = 2").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Folders to look in before the rest of the disk, such as Downloads.
    pub hot_folders: Vec<PathBuf>,
    /// Folders never to enter.
    pub exclude: Vec<PathBuf>,
    /// Files read at the same time. 0 means one per processor core, up to 8.
    pub workers: usize,
    /// Fully read a file again after this many days, even if it looks unchanged,
    /// because dates can be faked. 0 means on every scan.
    pub rehash_after_days: u32,
    /// Look for running programs, startup items and desktop shortcuts first.
    pub discover: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hot_folders: default_hot_folders(),
            exclude: default_exclusions(),
            workers: 0,
            rehash_after_days: 30,
            discover: true,
        }
    }
}

impl Config {
    /// Read settings from TOML text. Missing settings keep their defaults.
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| Error::Config(e.to_string()))
    }

    /// Read a settings file. A missing file means all defaults.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(Error::io(path, e)),
        }
    }

    /// The settings as TOML, for writing a starter file.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))
    }

    /// How many files to read at once.
    pub fn worker_count(&self) -> usize {
        match self.workers {
            0 => std::thread::available_parallelism().map_or(1, |n| n.get().min(8)),
            n => n.min(256),
        }
    }
}

fn default_hot_folders() -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Some(home) = std::env::home_dir() {
        found.push(home.join("Downloads"));
        found.push(home.join("Desktop"));
    }
    found.push(std::env::temp_dir());
    if cfg!(windows) {
        for name in ["APPDATA", "LOCALAPPDATA", "ProgramData"] {
            found.extend(std::env::var_os(name).map(PathBuf::from));
        }
    }
    found
}

/// Folders that are not real files, and would never end or could hang.
fn default_exclusions() -> Vec<PathBuf> {
    if cfg!(target_os = "linux") {
        ["/proc", "/sys", "/dev", "/run"].map(PathBuf::from).into()
    } else if cfg!(target_os = "macos") {
        // The second is the same disk as "/", mounted a second time.
        ["/dev", "/System/Volumes/Data"].map(PathBuf::from).into()
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_file_reads_back_the_same() {
        let config = Config::default();
        assert_eq!(Config::parse(&config.to_toml().unwrap()).unwrap(), config);
        assert!(!config.hot_folders.is_empty());
    }

    #[test]
    fn missing_file_means_defaults_but_a_bad_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("glorfindel.toml");
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        std::fs::write(&path, "workers = 'many'").unwrap();
        assert!(matches!(Config::load(&path), Err(Error::Config(_))));
        assert!(matches!(Config::load(dir.path()), Err(Error::Io { .. })));
    }

    #[test]
    fn worker_count_stays_sensible() {
        let with = |workers| {
            Config {
                workers,
                ..Config::default()
            }
            .worker_count()
        };
        assert!((1..=8).contains(&with(0)));
        assert_eq!(with(3), 3);
        assert_eq!(with(1_000_000), 256);
    }
}
