//! Joins the lookups to `glorfindel-core`: requests and answers become ledger
//! events, so the ledger stays the single source of truth.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use glorfindel_core::ledger::Event;
use glorfindel_core::meta::Millis;
use glorfindel_core::store::Store;
use glorfindel_core::verdict::{Opinion, State};

use crate::{Engine, FileKind, Finding, Hash, Journal, LogEntry, Report, SourceId, Verdict};

/// A store shared between the engine's journal and the caller.
pub type SharedStore = Arc<Mutex<Store>>;

fn lock(store: &SharedStore) -> MutexGuard<'_, Store> {
    store.lock().unwrap_or_else(|p| p.into_inner())
}

/// Records [`Event::Request`] before a request is sent, and passes every entry
/// on to `also` (usually the JSON lines log).
pub struct LedgerJournal<J> {
    store: SharedStore,
    also: J,
}

impl<J: Journal> LedgerJournal<J> {
    /// Write requests to `store` and everything to `also`.
    pub fn new(store: SharedStore, also: J) -> Self {
        LedgerJournal { store, also }
    }
}

impl<J: Journal> Journal for LedgerJournal<J> {
    fn record(&self, entry: &LogEntry) -> io::Result<()> {
        // NSRL is a local file, so it spends no allowance.
        if entry.outcome == "sent" && !matches!(entry.source, SourceId::Nsrl | SourceId::HashList) {
            let event = Event::Request {
                source: entry.source.name().to_owned(),
                subject: entry.hash.clone(),
            };
            lock(&self.store)
                .record(vec![event])
                .map_err(io::Error::other)?;
        }
        self.also.record(entry)
    }
}

/// The terms an answer came under. This decides whether it may be shared.
fn license(source: SourceId) -> &'static str {
    match source {
        SourceId::Nsrl => "public-domain",
        SourceId::Circl => "CC-BY-4.0",
        SourceId::MalwareBazaar => "abuse.ch-fair-use",
        SourceId::VirusTotal => "VirusTotal-ToS",
        SourceId::ClamAv => "unconfirmed",
        // The list's name is in the detail; its terms are the publisher's.
        SourceId::HashList => "see-list-publisher",
    }
}

fn state(verdict: &Verdict) -> State {
    match verdict {
        Verdict::Unknown => State::NotFound,
        Verdict::NoDetections { .. } => State::NoDetections,
        Verdict::Known => State::Known,
        Verdict::Suspicious { .. } => State::Suspicious,
        Verdict::Malicious { .. } => State::Malicious,
    }
}

/// Turn one finding about the content `sha256` into a ledger opinion.
pub fn opinion(finding: &Finding, sha256: &str, checked: Millis) -> Opinion {
    let counts = match finding.verdict {
        Verdict::NoDetections { engines } => format!("0 of {engines} engines"),
        Verdict::Suspicious {
            detections,
            engines,
        }
        | Verdict::Malicious {
            detections,
            engines,
        } => format!("{detections} of {engines} engines"),
        Verdict::Unknown | Verdict::Known => String::new(),
    };
    let label = finding.label.as_deref().unwrap_or_default();
    Opinion {
        sha256: sha256.to_ascii_lowercase(),
        source: finding.source.name().to_owned(),
        state: state(&finding.verdict),
        detail: format!("{counts} {label}").trim().to_owned(),
        license: license(finding.source).to_owned(),
        checked,
    }
}

/// A stored opinion, back as a finding. Engine counts aren't needed to decide
/// what to ask next, so they are not reconstructed.
fn prior(opinion: &Opinion) -> Option<Finding> {
    use SourceId::*;
    let source = [Nsrl, Circl, MalwareBazaar, VirusTotal, ClamAv, HashList]
        .into_iter()
        .find(|s| s.name() == opinion.source)?;
    let (detections, engines) = (0, 0);
    let verdict = match opinion.state {
        State::NotFound => Verdict::Unknown,
        State::Known => Verdict::Known,
        State::NoDetections => Verdict::NoDetections { engines },
        State::Suspicious => Verdict::Suspicious {
            detections,
            engines,
        },
        State::Malicious => Verdict::Malicious {
            detections,
            engines,
        },
    };
    Some(Finding::new(source, verdict))
}

/// A list imported after a file was checked must still catch it, so stored
/// misses are compared with the local lists again. Records and returns hits.
fn recheck_lists(
    store: &SharedStore,
    engine: &Engine,
) -> glorfindel_core::error::Result<Vec<(String, Report)>> {
    let source = SourceId::HashList;
    if !engine.source_ids().contains(&source) {
        return Ok(Vec::new());
    }
    let mut missed = BTreeSet::new();
    {
        let store = lock(store);
        store.index.each_path(|path| {
            let content = store.index.file(&path)?.and_then(|f| f.content);
            let Some(content) = content else {
                return Ok(());
            };
            let sha256 = content.digests.sha256;
            let opinions = store.index.opinions(&sha256)?;
            if opinions
                .iter()
                .any(|o| o.source == source.name() && o.state == State::NotFound)
            {
                missed.insert(sha256);
            }
            Ok(())
        })?;
    }
    let mut found = Vec::new();
    for sha256 in missed {
        let Ok(hash) = sha256.parse::<Hash>() else {
            continue;
        };
        let report = match engine.recheck(source, &hash) {
            Some(Ok(finding)) if finding.verdict != Verdict::Unknown => {
                let event =
                    Event::Verdict(opinion(&finding, &sha256, glorfindel_core::meta::now()));
                lock(store).record(vec![event])?;
                Report {
                    verdict: finding.verdict.clone(),
                    digests: finding.digests.clone(),
                    findings: vec![finding],
                    errors: Vec::new(),
                    complete: true,
                }
            }
            _ => continue,
        };
        found.push((sha256, report));
    }
    Ok(found)
}

/// Look up to `limit` programs and scripts that still need an answer, in the
/// scan's priority order, and record each new opinion. Files that seem to hold
/// secrets are never included. Returns what was learned.
///
/// Sources that fail or are rate limited record nothing, so their hashes stay
/// pending for the next call.
pub fn resolve_pending(
    store: &SharedStore,
    engine: &Engine,
    limit: usize,
) -> glorfindel_core::error::Result<Vec<(String, Report)>> {
    // First, because a file found on a local list needs no request at all.
    let rechecked = recheck_lists(store, engine)?;
    let mut work = askable(store, engine, limit)?;
    work.retain(|(sha256, ..)| !rechecked.iter().any(|(r, _)| r == sha256));
    let mut done = Vec::new();
    for (sha256, hash, known) in work.into_iter().take(limit) {
        let already = known.len();
        let report = engine.lookup_with_prior(&hash, FileKind::Executable, known);
        let now = glorfindel_core::meta::now();
        let events: Vec<Event> = report.findings[already..]
            .iter()
            .map(|f| Event::Verdict(opinion(f, &sha256, now)))
            .collect();
        lock(store).record(events)?;
        done.push((sha256, report));
    }
    // Old misses that are hits now come on top of `limit`.
    done.extend(rechecked);
    Ok(done)
}

/// Whether any program or script still has a question for some source, so that
/// a caller can tell "all answered" from "the limit was reached".
pub fn work_remains(store: &SharedStore, engine: &Engine) -> glorfindel_core::error::Result<bool> {
    Ok(!askable(store, engine, 1)?.is_empty())
}

/// A SHA-256 as text and parsed, with the opinions that still count.
type Question = (String, Hash, Vec<Finding>);

/// At least `limit` contents that some source can still be asked about, if there
/// are that many, most urgent first.
fn askable(
    store: &SharedStore,
    engine: &Engine,
    limit: usize,
) -> glorfindel_core::error::Result<Vec<Question>> {
    let now = glorfindel_core::meta::now();
    let mut work: BTreeMap<String, (usize, Hash, Vec<Finding>)> = BTreeMap::new();
    {
        let store = lock(store);
        for source in engine.source_ids() {
            // Some candidates have nothing left to ask (a known file keeps no
            // VirusTotal verdict), so widen until there are enough that do.
            // Otherwise those would crowd out the rest for good.
            let mut fetch = limit.max(1).saturating_mul(4);
            loop {
                let (files, _secret) = store.index.lookup_candidates(source.name(), fetch)?;
                let exhausted = files.len() < fetch;
                let mut actionable = 0;
                for (rank, content) in files.into_iter().filter_map(|f| f.content).enumerate() {
                    let sha256 = content.digests.sha256;
                    let Ok(hash) = sha256.parse::<Hash>() else {
                        continue;
                    };
                    let known: Vec<Finding> = store
                        .index
                        .opinions(&sha256)?
                        .iter()
                        // An answer that has grown old is a question again.
                        .filter(|opinion| !opinion.is_stale(now))
                        .filter_map(prior)
                        .collect();
                    if engine.would_ask(&hash, FileKind::Executable, &known) {
                        actionable += 1;
                        work.entry(sha256).or_insert((rank, hash, known));
                    }
                }
                if exhausted || actionable >= limit {
                    break;
                }
                fetch = fetch.saturating_mul(4);
            }
        }
    }
    let mut work: Vec<_> = work.into_iter().collect();
    work.sort_by_key(|(_, (rank, ..))| *rank);
    Ok(work
        .into_iter()
        .map(|(sha256, (_, hash, known))| (sha256, hash, known))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnginePolicy;
    use std::sync::atomic::AtomicBool;

    use glorfindel_core::config::Config;
    use glorfindel_core::scan::{self, Options};

    use crate::sources::{Source, SourceError};
    use crate::{Limit, RateLimiter, RequestLog};

    struct Fixed(SourceId, Verdict);

    impl Source for Fixed {
        fn id(&self) -> SourceId {
            self.0
        }
        fn query(&self, _: &Hash) -> Result<Finding, SourceError> {
            Ok(Finding::new(self.0, self.1.clone()))
        }
    }

    fn shared() -> (tempfile::TempDir, SharedStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(Store::open(dir.path()).unwrap()));
        (dir, store)
    }

    fn engine(store: &SharedStore, per_day: u32) -> Engine {
        let limit = Limit {
            per_minute: 10,
            per_day,
        };
        Engine::new(Default::default())
            .with_log(LedgerJournal::new(store.clone(), RequestLog::disabled()))
            .with_source(
                Fixed(SourceId::Circl, Verdict::Unknown),
                Some(RateLimiter::in_memory(limit)),
            )
    }

    fn requests(store: &SharedStore) -> u64 {
        lock(store).index.requests_since("circl", 0).unwrap()
    }

    #[test]
    fn a_sent_request_is_counted_in_the_ledger() {
        let (_dir, store) = shared();
        let hash: Hash = "a".repeat(64).parse().unwrap();
        engine(&store, 10).lookup(&hash, FileKind::Script);
        assert_eq!(requests(&store), 1);
    }

    #[test]
    fn a_refused_request_is_not_counted() {
        let (_dir, store) = shared();
        let hash: Hash = "a".repeat(64).parse().unwrap();
        engine(&store, 0).lookup(&hash, FileKind::Script);
        assert_eq!(requests(&store), 0);
    }

    #[test]
    fn local_nsrl_requests_spend_no_allowance() {
        let (_dir, store) = shared();
        let journal = LedgerJournal::new(store.clone(), RequestLog::disabled());
        let entry = LogEntry {
            at: 0,
            source: SourceId::Nsrl,
            hash: "a".repeat(64),
            outcome: "sent".into(),
            millis: 0,
        };
        journal.record(&entry).unwrap();
        assert_eq!(lock(&store).head().count, 0);
    }

    #[test]
    fn an_empty_store_has_nothing_pending() {
        let (_dir, store) = shared();
        let done = resolve_pending(&store, &engine(&store, 10), 5).unwrap();
        assert!(done.is_empty());
    }

    /// Scan `count` small scripts into a fresh store.
    fn scanned(count: usize) -> (tempfile::TempDir, tempfile::TempDir, SharedStore) {
        let files = tempfile::tempdir().unwrap();
        for i in 0..count {
            let script = format!("#!/bin/sh\necho {i}\n");
            std::fs::write(files.path().join(format!("{i}.sh")), script).unwrap();
        }
        let (data, store) = shared();
        let config = Config {
            hot_folders: Vec::new(),
            exclude: Vec::new(),
            discover: false,
            ..Config::default()
        };
        let options = Options {
            roots: vec![files.path().to_path_buf()],
            full: false,
            restart: false,
            limit: None,
        };
        let stop = AtomicBool::new(false);
        scan::run(&mut lock(&store), &config, &options, &stop, &mut |_| {}).unwrap();
        (files, data, store)
    }

    #[test]
    fn scanned_scripts_get_opinions_once() {
        let (_files, _data, store) = scanned(3);
        let engine = engine(&store, 10);
        let done = resolve_pending(&store, &engine, 10).unwrap();
        assert_eq!(done.len(), 3);
        for (sha256, report) in &done {
            assert!(report.complete);
            let stored = lock(&store).index.opinions(sha256).unwrap();
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].state, State::NotFound);
        }
        assert!(resolve_pending(&store, &engine, 10).unwrap().is_empty());
        assert_eq!(requests(&store), 3);
    }

    #[test]
    fn rate_limited_files_stay_pending() {
        let (_files, _data, store) = scanned(3);
        let first = resolve_pending(&store, &engine(&store, 1), 10).unwrap();
        assert_eq!(first.iter().filter(|(_, r)| r.complete).count(), 1);
        let second = resolve_pending(&store, &engine(&store, 10), 10).unwrap();
        assert_eq!(second.len(), 2);
    }

    #[test]
    fn known_files_do_not_starve_the_virustotal_queue() {
        let (_files, _data, store) = scanned(8);
        let policy = EnginePolicy {
            skip_virustotal_for_known: true,
        };
        let known = Engine::new(policy)
            .with_source(Fixed(SourceId::Circl, Verdict::Known), None)
            .with_source(Fixed(SourceId::VirusTotal, Verdict::Unknown), None);
        // One at a time: every file must be reached, though none needs VirusTotal.
        for _ in 0..8 {
            assert_eq!(resolve_pending(&store, &known, 1).unwrap().len(), 1);
        }
        assert!(resolve_pending(&store, &known, 1).unwrap().is_empty());
    }

    /// 2026-12-31, Claude: from the code review of pull request 2.
    #[test]
    fn a_new_local_hit_spends_no_request() {
        let (files, _data, store) = scanned(2);
        assert!(work_remains(&store, &engine(&store, 10)).unwrap());
        let path = files.path().join("lists.sqlite");
        let list = || crate::sources::HashList::open(&path).unwrap();
        // The list is empty at first, so both files are stored as misses.
        let local = Engine::new(Default::default()).with_source(list(), None);
        let all = resolve_pending(&store, &local, 10).unwrap();
        assert_eq!(all.len(), 2);
        list().import(all[0].0.as_bytes(), "mine").unwrap();
        let both = engine(&store, 10).with_source(list(), None);
        let found = resolve_pending(&store, &both, 10).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(requests(&store), 1, "only the file that is not listed");
    }

    #[test]
    fn verdicts_map_onto_core_states() {
        let cases = [
            (Verdict::Unknown, State::NotFound, ""),
            (Verdict::Known, State::Known, ""),
            (
                Verdict::NoDetections { engines: 7 },
                State::NoDetections,
                "0 of 7 engines",
            ),
            (
                Verdict::Suspicious {
                    detections: 1,
                    engines: 7,
                },
                State::Suspicious,
                "1 of 7 engines",
            ),
            (
                Verdict::Malicious {
                    detections: 6,
                    engines: 7,
                },
                State::Malicious,
                "6 of 7 engines",
            ),
        ];
        for (verdict, expected, detail) in cases {
            let finding = Finding::new(SourceId::VirusTotal, verdict);
            let got = opinion(&finding, "AB", 5);
            assert_eq!((got.state, got.detail.as_str()), (expected, detail));
            assert_eq!((got.sha256.as_str(), got.checked), ("ab", 5));
            assert_eq!(state(&prior(&got).unwrap().verdict), expected);
        }
    }

    #[test]
    fn labels_licences_and_unknown_sources() {
        let finding = Finding {
            label: Some("Emotet".into()),
            ..Finding::new(SourceId::MalwareBazaar, Verdict::Known)
        };
        let mut got = opinion(&finding, "ab", 0);
        assert_eq!(
            (got.detail.as_str(), got.license.as_str()),
            ("Emotet", "abuse.ch-fair-use")
        );
        got.source = "someone-else".into();
        assert!(prior(&got).is_none());
    }
}
