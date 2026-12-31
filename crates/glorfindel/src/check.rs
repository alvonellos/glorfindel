//! The lookup commands. `check` sends hashes, never files. `upload` sends one
//! file, and only after a person types their agreement.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use glorfindel_core::Error;
use glorfindel_core::ledger::Event;
use glorfindel_core::paths::{display, encode};
use glorfindel_core::secrets::Finder;
use glorfindel_core::store::Store;
use glorfindel_core::verdict::State;
use glorfindel_lookup::config::Config;
use glorfindel_lookup::core_bridge::{LedgerJournal, resolve_pending, work_remains};
use glorfindel_lookup::secrets::{ApiKey, KEYS, SecretStore};
use glorfindel_lookup::sources::{HashList, Http, VirusTotal};
use glorfindel_lookup::submit::{self, Consent};
use glorfindel_lookup::{RequestLog, SourceId, Verdict, setup};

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
    store_key(source, &raw, &KEYS)
}

fn store_key(source: SourceId, raw: &str, keys: &dyn SecretStore) -> Result<u8, Error> {
    let key = ApiKey::new(raw).map_err(failed)?;
    keys.set(source, &key).map_err(failed)?;
    Ok(0)
}

/// Exit code when something was found to be malware or suspicious.
pub const FOUND: u8 = 3;

/// Look up to `limit` waiting programs and scripts, and record the answers.
/// Exit code 3 means something was detected; otherwise 1 means something is
/// still unanswered.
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
    let mut lines = Vec::new();
    // The ledger can't be edited unnoticed, and VirusTotal keeps its own count:
    // take whichever says more was used, so a deleted quota file buys nothing.
    let midnight = {
        let now = glorfindel_core::meta::now();
        now - now.rem_euclid(86_400_000)
    };
    for source in setup.engine.source_ids() {
        let store = store.lock().unwrap_or_else(|p| p.into_inner());
        let used = store.index.requests_since(source.name(), midnight)?;
        setup
            .engine
            .absorb_usage(source, u32::try_from(used).unwrap_or(u32::MAX));
    }
    if let Some(virustotal) = &setup.virustotal {
        match virustotal.quota() {
            Ok(quota) => {
                setup.engine.absorb_usage(SourceId::VirusTotal, quota.used);
                let (used, allowed) = (quota.used, quota.allowed);
                lines.push(format!("VirusTotal quota: {used} of {allowed} used today"));
            }
            Err(e) => lines.push(format!("VirusTotal quota unknown: {e}")),
        }
    }
    let results = resolve_pending(&store, &setup.engine, limit)?;

    let more = work_remains(&store, &setup.engine)?;
    let mut unanswered = more || !setup.keyless.is_empty();
    let mut detected = false;
    for (sha256, report) in &results {
        let store = store.lock().unwrap_or_else(|p| p.into_inner());
        let files = store.index.by_hash(sha256)?;
        let verdict = format!("{:?}", report.verdict);
        let note = if report.complete { "" } else { " (incomplete)" };
        lines.push(format!("{sha256}  {verdict}{note}"));
        // Every copy, since each one has to be dealt with.
        lines.extend(files.iter().map(|f| format!("  at {}", display(&f.path))));
        detected |= matches!(
            report.verdict,
            Verdict::Suspicious { .. } | Verdict::Malicious { .. }
        );
        for (source, error) in &report.errors {
            lines.push(format!("  {}: {error}", source.name()));
        }
        unanswered |= !report.complete;
    }
    lines.push(format!("{} looked up.", results.len()));
    if more {
        lines.push("More files are waiting: run this again.".into());
    }
    for source in &setup.keyless {
        let name = source.name();
        lines.push(format!(
            "{name}: no API key, run: glorfindel set-key {name}"
        ));
    }
    let code = if detected {
        FOUND
    } else {
        u8::from(unanswered)
    };
    Ok(writeln!(out, "{}", lines.join("\n")).map(|()| code))
}

/// List every recorded file that any source called malware or suspicious.
pub fn detections(store: &Store, out: &mut dyn Write) -> Result<io::Result<u8>, Error> {
    let mut lines = Vec::new();
    store.index.each_path(|path| {
        let Some(file) = store.index.file(&path)? else {
            return Ok(());
        };
        let Some(content) = file.content else {
            return Ok(());
        };
        for opinion in store.index.opinions(&content.digests.sha256)? {
            if matches!(opinion.state, State::Suspicious | State::Malicious) {
                let (state, source) = (opinion.state, opinion.source);
                lines.push(format!("{state:?}  {source}  {}", display(&path)));
            }
        }
        Ok(())
    })?;
    let code = if lines.is_empty() {
        lines.push("No detections recorded. That does not mean the files are clean.".into());
        0
    } else {
        FOUND
    };
    Ok(writeln!(out, "{}", lines.join("\n")).map(|()| code))
}

/// Add a downloaded hash list to the local database.
pub fn import_hashes(
    folder: &Path,
    file: &Path,
    name: &str,
    out: &mut dyn Write,
) -> Result<io::Result<u8>, Error> {
    let reader = std::fs::File::open(file)
        .map(io::BufReader::new)
        .map_err(|e| Error::io(file, e))?;
    std::fs::create_dir_all(folder).map_err(|e| Error::io(folder, e))?;
    let list = HashList::open(&folder.join(setup::HASH_LIST_FILE)).map_err(failed)?;
    let done = list.import(reader, name).map_err(failed)?;
    let (added, rejected) = (done.added, done.rejected);
    // Nothing usable at all is a failure a script should notice.
    let code = u8::from(added == 0 && rejected > 0);
    Ok(writeln!(out, "{added} hashes added, {rejected} lines rejected.").map(|()| code))
}

/// Upload one file to VirusTotal after the person at the keyboard agrees.
pub fn upload(store: Store, file: &Path, out: &mut dyn Write) -> Result<io::Result<u8>, Error> {
    let input = io::stdin();
    // A script or a scheduled job can't consent.
    if !input.is_terminal() {
        return Err(failed(
            "upload only works when a person runs it in a terminal",
        ));
    }
    if cfg!(feature = "fake-services") {
        return Err(failed("this is a test build, which never uploads"));
    }
    let key = KEYS
        .get(SourceId::VirusTotal)
        .map_err(failed)?
        .ok_or_else(|| failed("no API key, run: glorfindel set-key virustotal"))?;
    let http = Http::new(VirusTotal::URL).map_err(failed)?;
    let virustotal = VirusTotal::new(http, key, 1);
    upload_with(store, file, &virustotal, &mut input.lock(), out)
}

fn upload_with(
    mut store: Store,
    file: &Path,
    virustotal: &VirusTotal,
    answer: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<io::Result<u8>, Error> {
    let size = std::fs::metadata(file).map_err(|e| Error::io(file, e))?;
    if !size.is_file() || size.len() > submit::MAX_BYTES {
        return Err(failed("only ordinary files up to 32 MB can be uploaded"));
    }
    let contents = std::fs::read(file).map_err(|e| Error::io(file, e))?;
    let mut secrets = Finder::default();
    secrets.update(&contents);
    if secrets.finish() {
        return Err(failed(
            "this file seems to hold a password or key, not uploading",
        ));
    }
    let name = file
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let prompt = format!(
        "{}\n{} ({} bytes)\nType the word upload to send it: ",
        submit::WARNING,
        // Escaped, so a crafted name can't disguise which file is sent.
        display(&encode(file)),
        contents.len()
    );
    let mut typed = String::new();
    let asked = write!(out, "{prompt}").and_then(|()| out.flush());
    asked.map_err(|e| Error::io("output", e))?;
    answer
        .read_line(&mut typed)
        .map_err(|e| Error::io("input", e))?;
    let Some(consent) = Consent::from_typed(&typed) else {
        return Ok(writeln!(out, "Not uploaded.").map(|()| 1));
    };
    // Recorded before sending, like every other request.
    store.record(vec![
        Event::Request {
            source: SourceId::VirusTotal.name().to_owned(),
            subject: name.clone(),
        },
        Event::Note {
            text: format!("uploading {name} to VirusTotal with consent"),
        },
    ])?;
    let id = submit::upload(virustotal, &name, &contents, consent).map_err(failed)?;
    Ok(writeln!(out, "Uploaded. Analysis {id}").map(|()| 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use glorfindel_lookup::secrets::SecretError;

    fn try_upload(contents: &str, typed: &str) -> (Result<u8, String>, String, u64) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("tool.sh");
        std::fs::write(&file, contents).unwrap();
        let data = dir.path().join("data");
        let store = Store::open(&data).unwrap();
        // Nothing listens here, so an attempted send fails.
        let http = Http::new("http://127.0.0.1:1").unwrap();
        let virustotal = VirusTotal::new(http, ApiKey::new("k").unwrap(), 1);
        let mut out = Vec::new();
        let code = upload_with(store, &file, &virustotal, &mut typed.as_bytes(), &mut out)
            .map(|written| written.unwrap())
            .map_err(|e| e.to_string());
        let recorded = Store::open(&data).unwrap().head().count;
        (code, String::from_utf8(out).unwrap(), recorded)
    }

    /// A credential store in memory. The real one belongs to the person.
    #[derive(Default)]
    struct Keys(Mutex<Vec<(SourceId, ApiKey)>>);

    impl SecretStore for Keys {
        fn get(&self, source: SourceId) -> Result<Option<ApiKey>, SecretError> {
            let keys = self.0.lock().unwrap();
            Ok(keys
                .iter()
                .find(|(s, _)| *s == source)
                .map(|(_, k)| k.clone()))
        }

        fn set(&self, source: SourceId, key: &ApiKey) -> Result<(), SecretError> {
            self.0.lock().unwrap().push((source, key.clone()));
            Ok(())
        }
    }

    #[test]
    fn a_key_is_checked_and_then_stored() {
        let keys = Keys::default();
        assert!(store_key(SourceId::VirusTotal, "", &keys).is_err());
        assert!(keys.get(SourceId::VirusTotal).unwrap().is_none());
        assert_eq!(store_key(SourceId::VirusTotal, "abc", &keys).unwrap(), 0);
        let stored = keys.get(SourceId::VirusTotal).unwrap().unwrap();
        assert_eq!(stored.expose(), "abc");
        assert!(keys.get(SourceId::MalwareBazaar).unwrap().is_none());
    }

    #[test]
    fn sources_without_a_key_are_named_and_nothing_is_asked() {
        let dir = tempfile::tempdir().unwrap();
        let limit = "limit = { per_minute = 1, per_day = 1 }";
        let settings = format!(
            "[virustotal]\nenabled = true\n{limit}\n[malwarebazaar]\nenabled = true\n{limit}\n\
             [circl]\nenabled = false\n{limit}\n"
        );
        std::fs::write(dir.path().join("lookup.toml"), settings).unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut out = Vec::new();
        let code = check(store, dir.path(), 10, &Keys::default(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(code.unwrap(), 1, "{text}");
        assert!(text.starts_with("0 looked up."), "{text}");
        for name in ["virustotal", "malwarebazaar"] {
            let hint = format!("{name}: no API key, run: glorfindel set-key {name}");
            assert!(text.contains(&hint), "{text}");
        }
    }

    /// 2026-12-31, Claude: from the code review of pull request 7.
    #[test]
    fn a_limit_that_leaves_files_waiting_is_not_success() {
        let files = tempfile::tempdir().unwrap();
        for name in ["one", "two"] {
            let script = format!("#!/bin/sh\necho {name}\n");
            std::fs::write(files.path().join(format!("{name}.sh")), script).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let off = "enabled = false\nlimit = { per_minute = 1, per_day = 1 }\n";
        let settings = format!("[virustotal]\n{off}[circl]\n{off}[malwarebazaar]\n{off}");
        std::fs::write(dir.path().join("lookup.toml"), settings).unwrap();
        let list = dir.path().join("bad.txt");
        std::fs::write(&list, "a".repeat(64)).unwrap();
        import_hashes(dir.path(), &list, "mine", &mut Vec::new())
            .unwrap()
            .unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let config = glorfindel_core::config::Config {
            hot_folders: vec![],
            discover: false,
            ..Default::default()
        };
        let options = glorfindel_core::scan::Options {
            roots: vec![files.path().into()],
            ..Default::default()
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        glorfindel_core::scan::run(&mut store, &config, &options, &stop, &mut |_| {}).unwrap();
        drop(store);
        let ask = |limit| {
            let store = Store::open(dir.path()).unwrap();
            let mut out = Vec::new();
            let code = check(store, dir.path(), limit, &Keys::default(), &mut out).unwrap();
            (code.unwrap(), String::from_utf8(out).unwrap())
        };
        let (code, text) = ask(1);
        assert_eq!(code, 1, "{text}");
        assert!(text.contains("More files are waiting"), "{text}");
        let (code, text) = ask(1);
        assert_eq!(code, 0, "{text}");
    }

    #[test]
    fn no_detections_is_never_called_clean() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut out = Vec::new();
        assert_eq!(detections(&store, &mut out).unwrap().unwrap(), 0);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("does not mean the files are clean"), "{text}");
    }

    #[test]
    fn declining_sends_and_records_nothing() {
        let (code, out, recorded) = try_upload("echo hi\n", "no\n");
        assert_eq!((code, recorded), (Ok(1), 0));
        assert!(out.contains("cannot be taken back") && out.ends_with("Not uploaded.\n"));
    }

    #[test]
    fn files_with_secrets_are_refused_before_asking() {
        let (code, out, recorded) = try_upload("-----BEGIN PRIVATE KEY-----\n", "upload\n");
        assert!(code.unwrap_err().contains("password or key"));
        assert!(out.is_empty() && recorded == 0);
    }

    #[test]
    fn an_agreed_upload_is_recorded_before_it_is_sent() {
        let (code, _, recorded) = try_upload("echo hi\n", "upload\n");
        assert!(code.is_err());
        assert_eq!(recorded, 2);
    }
}
