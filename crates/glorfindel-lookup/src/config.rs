//! External configuration (`lookup.toml`). Every field has a safe default.

use std::path::Path;

use serde::Deserialize;

use crate::Limit;

/// Errors loading the file.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Could not read it.
    #[error("cannot read config: {0}")]
    Io(#[from] std::io::Error),
    /// Not valid TOML, or has a key we don't know.
    #[error("invalid config: {0}")]
    Parse(#[from] toml::de::Error),
}

/// Settings for one remote source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    /// Whether to query it at all.
    pub enabled: bool,
    /// Request quota.
    pub limit: Limit,
}

/// The whole file. A section that is present must be complete, so a typo can't
/// silently fall back to a different quota.
///
/// ```
/// use glorfindel_lookup::config::Config;
/// let cfg = Config::parse(
///     "[virustotal]\nenabled = true\nlimit = { per_minute = 2, per_day = 100 }",
/// ).unwrap();
/// assert_eq!(cfg.virustotal.limit.per_minute, 2);
/// assert_eq!(cfg.circl, Config::default().circl);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// VirusTotal; defaults to the free-tier quota.
    pub virustotal: SourceConfig,
    /// MalwareBazaar.
    pub malwarebazaar: SourceConfig,
    /// CIRCL hashlookup.
    pub circl: SourceConfig,
    /// Don't spend VirusTotal quota on hashes already listed as known software.
    /// Off by default (audit, 2026-12-31): CIRCL and NSRL list hacking tools
    /// too, so turning this on means VirusTotal is never asked about them.
    pub skip_virustotal_for_known: bool,
    /// Detections needed to call a file malicious rather than suspicious.
    pub malicious_threshold: u32,
    /// An NSRL RDSv3 database to consult offline.
    pub nsrl_database: Option<std::path::PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        let source = |per_minute, per_day| SourceConfig {
            enabled: true,
            limit: Limit {
                per_minute,
                per_day,
            },
        };
        Config {
            virustotal: source(4, 500),
            // Neither publishes a hash-query number; these are polite guesses.
            malwarebazaar: source(30, 2_000),
            circl: source(60, 5_000),
            skip_virustotal_for_known: false,
            malicious_threshold: 3,
            nsrl_database: None,
        }
    }
}

impl Config {
    /// Parse TOML text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(text)?)
    }

    /// Read a file; a missing file means defaults.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_free_tier() {
        let c = Config::default();
        assert_eq!(
            c.virustotal.limit,
            Limit {
                per_minute: 4,
                per_day: 500
            }
        );
        assert!(!c.skip_virustotal_for_known);
        assert_eq!(c.malicious_threshold, 3);
    }

    #[test]
    fn empty_text_is_default() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
    }

    #[test]
    fn typos_are_rejected() {
        for bad in [
            "virus_total = 1",
            "[virustotal]\nenabled = true",
            "[circl]\nenabled=true\nlimit={per_minute=1,per_day=1}\nextra=1",
        ] {
            assert!(
                matches!(Config::parse(bad), Err(ConfigError::Parse(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn loads_files_and_tolerates_absence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lookup.toml");
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        std::fs::write(&path, "malicious_threshold = 7").unwrap();
        assert_eq!(Config::load(&path).unwrap().malicious_threshold, 7);
        assert!(matches!(Config::load(dir.path()), Err(ConfigError::Io(_))));
    }

    #[test]
    fn shipped_example_parses_to_defaults() {
        let text = include_str!("../lookup.example.toml");
        assert_eq!(Config::parse(text).unwrap(), Config::default());
    }
}
