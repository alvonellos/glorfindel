//! Small command line tool: store keys, and look up a hash by hand.

use std::process::ExitCode;

use glorfindel_lookup::config::Config;
use glorfindel_lookup::secrets::{ApiKey, SecretStore};
use glorfindel_lookup::sources::clamav::ClamScan;
use glorfindel_lookup::{FileKind, Hash, RequestLog, SourceId, setup};

const USAGE: &str = "usage:
  glorfindel-lookup set-key virustotal|malwarebazaar
  glorfindel-lookup check <md5|sha1|sha256>
  glorfindel-lookup scan <file>          (local ClamAV, nothing is sent)
State (lookup.toml, request log, quota counters) lives in the current directory.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["set-key", name] => set_key(name),
        ["check", hex] => check(&hex.parse().map_err(|e| format!("{e}"))?),
        ["scan", file] => scan(file),
        _ => Err(USAGE.to_owned()),
    }
}

fn scan(file: &str) -> Result<(), String> {
    let finding = ClamScan::default()
        .scan(file.as_ref())
        .map_err(|e| e.to_string())?;
    println!(
        "clamav: {:?} {}",
        finding.verdict,
        finding.label.as_deref().unwrap_or("")
    );
    Ok(())
}

#[cfg(any(feature = "keyring", feature = "fake-services"))]
fn store() -> Option<impl SecretStore> {
    Some(glorfindel_lookup::secrets::KEYS)
}

#[cfg(not(any(feature = "keyring", feature = "fake-services")))]
fn store() -> Option<NoStore> {
    None
}

#[cfg(not(any(feature = "keyring", feature = "fake-services")))]
struct NoStore;

#[cfg(not(any(feature = "keyring", feature = "fake-services")))]
impl SecretStore for NoStore {
    fn get(&self, _: SourceId) -> Result<Option<ApiKey>, glorfindel_lookup::secrets::SecretError> {
        Ok(None)
    }
    fn set(&self, _: SourceId, _: &ApiKey) -> Result<(), glorfindel_lookup::secrets::SecretError> {
        Ok(())
    }
}

fn set_key(name: &str) -> Result<(), String> {
    let source = match name {
        "virustotal" => SourceId::VirusTotal,
        "malwarebazaar" => SourceId::MalwareBazaar,
        _ => return Err(USAGE.to_owned()),
    };
    let store = store().ok_or("built without the keyring feature")?;
    // Read without echo, never from argv, so it stays out of shell history.
    let raw = rpassword::prompt_password("API key: ").map_err(|e| e.to_string())?;
    let key = ApiKey::new(&raw).map_err(|e| e.to_string())?;
    store.set(source, &key).map_err(|e| e.to_string())
}

fn check(hash: &Hash) -> Result<(), String> {
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let config = Config::load("lookup.toml".as_ref()).map_err(|e| text(&e))?;
    let log = RequestLog::open("lookup-requests.jsonl".as_ref()).map_err(|e| text(&e))?;
    let keys = store().ok_or("built without the keyring feature")?;
    let setup::Setup {
        engine, keyless, ..
    } = setup::build(&config, ".".as_ref(), &keys, log)?;
    // Someone typing a hash by hand is asking about code, not a document.
    let report = engine.lookup(hash, FileKind::Executable);
    println!(
        "verdict: {:?}{}",
        report.verdict,
        if report.complete && keyless.is_empty() {
            ""
        } else {
            " (incomplete)"
        }
    );
    for f in &report.findings {
        println!(
            "  {}: {:?} {}",
            f.source.name(),
            f.verdict,
            f.label.as_deref().unwrap_or("")
        );
    }
    for source in keyless {
        println!(
            "  {0}: no API key, run: glorfindel-lookup set-key {0}",
            source.name()
        );
    }
    for (source, error) in &report.errors {
        println!("  {}: {error}", source.name());
    }
    Ok(())
}
