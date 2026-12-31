//! Builds an [`Engine`] from the settings and stored keys, so that every
//! command uses the same sources, quotas and order.

use std::path::Path;
use std::sync::Arc;

use crate::config::{Config, SourceConfig};
use crate::secrets::SecretStore;
use crate::sources::{Circl, Http, MalwareBazaar, VirusTotal};
use crate::{Engine, EnginePolicy, Journal, RateLimiter, SourceId, SystemClock};

/// An engine, plus the sources that are switched on but have no API key.
pub struct Setup {
    /// Ready to use. Sources are asked local first, VirusTotal last.
    pub engine: Engine,
    /// Sources left out for lack of a key. Don't call a result complete.
    pub keyless: Vec<SourceId>,
    /// The VirusTotal client, if it is in use, for asking about quota.
    pub virustotal: Option<VirusTotal>,
}

/// File name of the imported hash lists inside the data folder.
pub const HASH_LIST_FILE: &str = "hashes.db";

fn limiter(
    state_dir: &Path,
    source: SourceId,
    config: &SourceConfig,
) -> Result<Option<RateLimiter>, String> {
    let path = state_dir.join(format!("quota-{}.json", source.name()));
    RateLimiter::persistent(config.limit, Arc::new(SystemClock), path)
        .map(Some)
        .map_err(|e| format!("{} quota file: {e}", source.name()))
}

/// The address to use for `source`: the real one, in every normal build.
#[cfg(not(feature = "fake-services"))]
fn address(_: SourceId, real: &str) -> Result<String, String> {
    Ok(real.to_owned())
}

/// The address to use for `source`: a fake on this computer, never the real one.
///
/// NOTE(2026-12-31, Claude): the end-to-end tests run the real program, so it
/// needs a way to reach a fake server. A setting would let malware redirect
/// lookups and hide itself, so this exists only behind a feature that release
/// builds refuse. Without the variable it points at a closed port, so that a
/// test can never spend real quota by accident.
#[cfg(feature = "fake-services")]
fn address(source: SourceId, _real: &str) -> Result<String, String> {
    let base = std::env::var("GLORFINDEL_FAKE_SERVICES");
    fake_address(source, base.as_deref().unwrap_or("http://127.0.0.1:1"))
}

#[cfg(feature = "fake-services")]
fn fake_address(source: SourceId, base: &str) -> Result<String, String> {
    let port = base.strip_prefix("http://127.0.0.1:");
    match port.map(str::parse::<u16>) {
        Some(Ok(port)) => Ok(format!("http://127.0.0.1:{port}/{}", source.name())),
        _ => Err(format!("{base}: fake services must be on 127.0.0.1")),
    }
}

/// Assemble the engine. Quota counters are kept in `state_dir`, which must
/// exist. Nothing is sent until a lookup is made.
pub fn build(
    config: &Config,
    state_dir: &Path,
    keys: &dyn SecretStore,
    journal: impl Journal + 'static,
) -> Result<Setup, String> {
    let policy = EnginePolicy {
        skip_virustotal_for_known: config.skip_virustotal_for_known,
    };
    let mut engine = Engine::new(policy).with_log(journal);
    let mut keyless = Vec::new();
    let mut virustotal = None;
    let key = |id| keys.get(id).map_err(|e| e.to_string());
    let http = |id, real| Http::new(&address(id, real)?).map_err(|e| e.to_string());

    #[cfg(feature = "nsrl")]
    {
        let path = state_dir.join(HASH_LIST_FILE);
        if path.exists() {
            let list = crate::sources::HashList::open(&path).map_err(|e| e.to_string())?;
            engine = engine.with_source(list, None);
        }
    }
    if let Some(path) = &config.nsrl_database {
        #[cfg(feature = "nsrl")]
        {
            let nsrl = crate::sources::Nsrl::open(path).map_err(|e| e.to_string())?;
            engine = engine.with_source(nsrl, None);
        }
        #[cfg(not(feature = "nsrl"))]
        return Err(format!(
            "{}: this build has no nsrl support",
            path.display()
        ));
    }
    if config.malwarebazaar.enabled {
        let id = SourceId::MalwareBazaar;
        match key(id)? {
            Some(k) => {
                let source = MalwareBazaar::new(http(id, MalwareBazaar::URL)?, k);
                let limit = limiter(state_dir, id, &config.malwarebazaar)?;
                engine = engine.with_source(source, limit);
            }
            None => keyless.push(id),
        }
    }
    if config.circl.enabled {
        let limit = limiter(state_dir, SourceId::Circl, &config.circl)?;
        engine = engine.with_source(Circl::new(http(SourceId::Circl, Circl::URL)?), limit);
    }
    if config.virustotal.enabled {
        let id = SourceId::VirusTotal;
        match key(id)? {
            Some(k) => {
                let threshold = config.malicious_threshold;
                let source = VirusTotal::new(http(id, VirusTotal::URL)?, k, threshold);
                let limit = limiter(state_dir, id, &config.virustotal)?;
                virustotal = Some(source.clone());
                engine = engine.with_source(source, limit);
            }
            None => keyless.push(id),
        }
    }
    Ok(Setup {
        engine,
        keyless,
        virustotal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RequestLog;
    use crate::secrets::{ApiKey, SecretError};

    struct Keys(bool);

    impl SecretStore for Keys {
        fn get(&self, _: SourceId) -> Result<Option<ApiKey>, SecretError> {
            if self.0 {
                ApiKey::new("k").map(Some)
            } else {
                Ok(None)
            }
        }
        fn set(&self, _: SourceId, _: &ApiKey) -> Result<(), SecretError> {
            Ok(())
        }
    }

    fn built(config: &Config, keys: bool) -> Result<Setup, String> {
        let dir = tempfile::tempdir().unwrap();
        build(config, dir.path(), &Keys(keys), RequestLog::disabled())
    }

    #[test]
    fn virustotal_is_asked_last() {
        let setup = built(&Config::default(), true).unwrap();
        use SourceId::*;
        assert_eq!(
            setup.engine.source_ids(),
            [MalwareBazaar, Circl, VirusTotal]
        );
        assert!(setup.keyless.is_empty());
    }

    #[test]
    fn missing_keys_are_reported_not_ignored() {
        let setup = built(&Config::default(), false).unwrap();
        assert_eq!(setup.engine.source_ids(), [SourceId::Circl]);
        assert_eq!(
            setup.keyless,
            [SourceId::MalwareBazaar, SourceId::VirusTotal]
        );
    }

    #[test]
    fn switched_off_sources_are_left_out() {
        let mut config = Config::default();
        config.circl.enabled = false;
        config.virustotal.enabled = false;
        config.malwarebazaar.enabled = false;
        let setup = built(&config, true).unwrap();
        assert!(setup.engine.source_ids().is_empty() && setup.keyless.is_empty());
    }

    #[test]
    fn a_missing_nsrl_database_is_an_error() {
        let config = Config {
            nsrl_database: Some("absent.db".into()),
            ..Config::default()
        };
        assert!(built(&config, true).is_err());
    }

    #[cfg(not(feature = "fake-services"))]
    #[test]
    fn normal_builds_use_the_real_services() {
        let real = address(SourceId::VirusTotal, VirusTotal::URL).unwrap();
        assert_eq!(real, "https://www.virustotal.com/api/v3");
    }

    #[cfg(feature = "fake-services")]
    #[test]
    fn fake_services_can_only_be_on_this_computer() {
        let ok = fake_address(SourceId::Circl, "http://127.0.0.1:8080").unwrap();
        assert_eq!(ok, "http://127.0.0.1:8080/circl");
        for bad in [
            "",
            "https://example.com",
            "http://127.0.0.1",
            "http://127.0.0.1:80@example.com",
            "http://127.0.0.1:80/x",
            "http://127.0.0.1.example.com:80",
        ] {
            assert!(fake_address(SourceId::Circl, bad).is_err(), "{bad}");
        }
    }
}
