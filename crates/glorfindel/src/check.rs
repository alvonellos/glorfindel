//! `glorfindel check` and `glorfindel set-key`: the only commands that talk to
//! outside sources, and they send hashes, never files.

use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use glorfindel_core::Error;
use glorfindel_core::paths::display;
use glorfindel_core::store::Store;
use glorfindel_lookup::config::Config;
use glorfindel_lookup::core_bridge::{LedgerJournal, resolve_pending};
use glorfindel_lookup::secrets::{ApiKey, OsStore, SecretStore};
use glorfindel_lookup::{RequestLog, SourceId, setup};

/// The sources that need a key.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum KeyedSource {
    /// VirusTotal.
    Virustotal,
    /// abuse.ch MalwareBazaar.
    Malwarebazaar,
}

fn failed(message: impl std::fmt::Display) -> Error {
    Error::Config(message.to_string())
}

/// Ask for a key without showing it, and put it in the credential store.
pub fn set_key(source: KeyedSource) -> Result<u8, Error> {
    let source = match source {
        KeyedSource::Virustotal => SourceId::VirusTotal,
        KeyedSource::Malwarebazaar => SourceId::MalwareBazaar,
    };
    // Never taken from the command line, so it stays out of shell history.
    let raw = rpassword::prompt_password("API key: ").map_err(failed)?;
    let key = ApiKey::new(&raw).map_err(failed)?;
    OsStore.set(source, &key).map_err(failed)?;
    Ok(0)
}

/// Look up to `limit` waiting programs and scripts, and record the answers.
/// Exit code 1 means there is still something unanswered.
pub fn check(
    store: Store,
    folder: &Path,
    limit: usize,
    keys: &dyn SecretStore,
    out: &mut dyn Write,
) -> Result<io::Result<u8>, Error> {
    let config = Config::load(&folder.join("lookup.toml")).map_err(failed)?;
    let store = Arc::new(Mutex::new(store));
    let log = RequestLog::open(&folder.join("lookup-requests.jsonl"))
        .map_err(|e| Error::io("lookup-requests.jsonl", e))?;
    let journal = LedgerJournal::new(store.clone(), log);
    let setup = setup::build(&config, folder, keys, journal).map_err(failed)?;
    let results = resolve_pending(&store, &setup.engine, limit)?;

    let mut lines = Vec::new();
    let mut unanswered = !setup.keyless.is_empty();
    for (sha256, report) in &results {
        let store = store.lock().unwrap_or_else(|p| p.into_inner());
        let files = store.index.by_hash(sha256)?;
        let path = files.first().map_or_else(String::new, |f| display(&f.path));
        let verdict = format!("{:?}", report.verdict);
        let note = if report.complete { "" } else { " (incomplete)" };
        lines.push(format!("{sha256}  {verdict}{note}  {path}"));
        for (source, error) in &report.errors {
            lines.push(format!("  {}: {error}", source.name()));
        }
        unanswered |= !report.complete;
    }
    lines.push(format!("{} looked up.", results.len()));
    for source in &setup.keyless {
        let name = source.name();
        lines.push(format!(
            "{name}: no API key, run: glorfindel set-key {name}"
        ));
    }
    Ok(writeln!(out, "{}", lines.join("\n")).map(|()| u8::from(unanswered)))
}
