//! Asks the sources in order and combines what they say.

use std::time::Instant;

use crate::sources::{Source, SourceError};
use crate::{
    Clock, Digests, FileKind, Finding, Hash, Journal, LogEntry, RateLimiter, RequestLog, SourceId,
    SystemClock, Verdict,
};

/// Choices about which sources to skip.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnginePolicy {
    /// Skip VirusTotal once a hash is listed as known software.
    pub skip_virustotal_for_known: bool,
}

/// The combined answer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    /// The most alarming finding.
    pub verdict: Verdict,
    /// Every other digest learned, for the equivalency database.
    pub digests: Digests,
    /// Who said what.
    pub findings: Vec<Finding>,
    /// Sources that should have answered and couldn't.
    pub errors: Vec<(SourceId, SourceError)>,
    /// `true` when at least one source was asked and none failed. When `false`,
    /// queue the hash as pending and retry later.
    pub complete: bool,
}

struct Slot {
    source: Box<dyn Source>,
    limiter: Option<RateLimiter>,
}

/// Sources in priority order.
pub struct Engine {
    slots: Vec<Slot>,
    policy: EnginePolicy,
    log: Box<dyn Journal>,
    clock: Box<dyn Clock>,
}

impl Engine {
    /// No sources and no log yet.
    pub fn new(policy: EnginePolicy) -> Self {
        Engine {
            slots: Vec::new(),
            policy,
            log: Box::new(RequestLog::disabled()),
            clock: Box::new(SystemClock),
        }
    }

    /// Record every request.
    pub fn with_log(mut self, log: impl Journal + 'static) -> Self {
        self.log = Box::new(log);
        self
    }

    /// Add a source; earlier ones are asked first. Remote sources should always
    /// have a limiter.
    pub fn with_source(
        mut self,
        source: impl Source + 'static,
        limiter: Option<RateLimiter>,
    ) -> Self {
        self.slots.push(Slot {
            source: Box::new(source),
            limiter,
        });
        self
    }

    /// Tell a source's limiter how many requests were already used today.
    pub fn absorb_usage(&self, source: SourceId, used: u32) {
        for slot in &self.slots {
            if slot.source.id() == source
                && let Some(limiter) = &slot.limiter
            {
                limiter.absorb(used);
            }
        }
    }

    /// Ask a changeable local source again. `None` if `source` isn't one.
    pub fn recheck(&self, source: SourceId, hash: &Hash) -> Option<Result<Finding, SourceError>> {
        let slot = self.slots.iter().find(|s| s.source.id() == source)?;
        slot.source.recheck(hash)
    }

    /// The sources in the order they are asked.
    pub fn source_ids(&self) -> Vec<SourceId> {
        self.slots.iter().map(|s| s.source.id()).collect()
    }

    /// Look one hash up. Stops at the first malicious finding.
    pub fn lookup(&self, hash: &Hash, kind: FileKind) -> Report {
        self.lookup_with_prior(hash, kind, Vec::new())
    }

    /// Whether any source still has something to say, given what is known.
    pub fn would_ask(&self, hash: &Hash, kind: FileKind, prior: &[Finding]) -> bool {
        !prior
            .iter()
            .any(|f| matches!(f.verdict, Verdict::Malicious { .. }))
            && self
                .slots
                .iter()
                .any(|s| self.eligible(s, hash, kind, prior))
    }

    fn eligible(&self, slot: &Slot, hash: &Hash, kind: FileKind, have: &[Finding]) -> bool {
        let source = &slot.source;
        let id = source.id();
        let known = have.iter().any(|f| f.verdict == Verdict::Known);
        (kind.may_query_remote() || !source.is_remote())
            && source.supports(hash)
            && !have.iter().any(|f| f.source == id)
            && !(id == SourceId::VirusTotal && known && self.policy.skip_virustotal_for_known)
    }

    /// Like [`Engine::lookup`], but sources already in `prior` are not asked
    /// again, and their findings count.
    pub fn lookup_with_prior(&self, hash: &Hash, kind: FileKind, prior: Vec<Finding>) -> Report {
        let mut findings = prior;
        let mut errors = Vec::new();
        for slot in &self.slots {
            if !self.eligible(slot, hash, kind, &findings) {
                continue;
            }
            let id = slot.source.id();
            match self.ask(slot, hash) {
                Ok(finding) => {
                    let stop = matches!(finding.verdict, Verdict::Malicious { .. });
                    findings.push(finding);
                    if stop {
                        break;
                    }
                }
                Err(e) => errors.push((id, e)),
            }
        }
        let verdict = findings
            .iter()
            .map(|f| f.verdict.clone())
            .max()
            .unwrap_or(Verdict::Unknown);
        let complete = errors.is_empty() && !findings.is_empty();
        let mut digests = Digests::default();
        for finding in &findings {
            digests.merge(&finding.digests);
        }
        Report {
            verdict,
            digests,
            findings,
            errors,
            complete,
        }
    }

    fn ask(&self, slot: &Slot, hash: &Hash) -> Result<Finding, SourceError> {
        let id = slot.source.id();
        if let Some(limiter) = &slot.limiter
            && let Err(wait) = limiter.try_acquire()
        {
            let _ = self.record(id, hash, "rate_limited".into(), 0);
            return Err(SourceError::RateLimited(wait));
        }
        // Logged before sending: if the log can't be written, nothing is sent.
        self.record(id, hash, "sent".into(), 0)
            .map_err(|e| SourceError::Transport(format!("request log: {e}")))?;
        let started = Instant::now();
        let result = slot.source.query(hash);
        if let (Err(SourceError::RateLimited(wait)), Some(limiter)) = (&result, &slot.limiter) {
            limiter.block_for(*wait);
        }
        let outcome = match &result {
            Ok(f) if f.verdict == Verdict::Unknown => "not_found".to_owned(),
            Ok(_) => "found".to_owned(),
            Err(e) => format!("error: {e}"),
        };
        let millis = started.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
        let _ = self.record(id, hash, outcome, millis);
        result
    }

    fn record(
        &self,
        source: SourceId,
        hash: &Hash,
        outcome: String,
        millis: u64,
    ) -> std::io::Result<()> {
        self.log.record(&LogEntry {
            at: self.clock.now(),
            source,
            hash: hash.to_string(),
            outcome,
            millis,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limit;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct Stub {
        id: SourceId,
        remote: bool,
        answer: Result<Verdict, SourceError>,
        calls: Arc<AtomicUsize>,
    }

    impl Source for Stub {
        fn id(&self) -> SourceId {
            self.id
        }
        fn is_remote(&self) -> bool {
            self.remote
        }
        fn query(&self, _: &Hash) -> Result<Finding, SourceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.answer
                .clone()
                .map(|verdict| Finding::new(self.id, verdict))
        }
    }

    fn stub(id: SourceId, answer: Result<Verdict, SourceError>) -> (Stub, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Stub {
                id,
                remote: true,
                answer,
                calls: calls.clone(),
            },
            calls,
        )
    }

    fn hash() -> Hash {
        "e".repeat(64).parse().unwrap()
    }

    const BAD: Verdict = Verdict::Malicious {
        detections: 1,
        engines: 1,
    };

    fn run(engine: &Engine) -> Report {
        engine.lookup(&hash(), FileKind::Executable)
    }

    #[test]
    fn worst_verdict_wins() {
        let (a, _) = stub(SourceId::Circl, Ok(Verdict::Known));
        let (b, _) = stub(SourceId::MalwareBazaar, Ok(BAD));
        let report = run(&Engine::new(Default::default())
            .with_source(a, None)
            .with_source(b, None));
        assert_eq!(report.verdict, BAD);
        assert_eq!(report.findings.len(), 2);
        assert!(report.complete);
    }

    #[test]
    fn malicious_stops_the_search() {
        let (a, _) = stub(SourceId::MalwareBazaar, Ok(BAD));
        let (b, calls) = stub(SourceId::VirusTotal, Ok(Verdict::Unknown));
        run(&Engine::new(Default::default())
            .with_source(a, None)
            .with_source(b, None));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn known_files_save_virustotal_quota_unless_told_otherwise() {
        for (skip, expected) in [(true, 0), (false, 1)] {
            let (a, _) = stub(SourceId::Circl, Ok(Verdict::Known));
            let (b, calls) = stub(SourceId::VirusTotal, Ok(Verdict::Unknown));
            let policy = EnginePolicy {
                skip_virustotal_for_known: skip,
            };
            run(&Engine::new(policy)
                .with_source(a, None)
                .with_source(b, None));
            assert_eq!(calls.load(Ordering::SeqCst), expected);
        }
    }

    #[test]
    fn by_default_a_known_file_is_still_sent_to_virustotal() {
        let (a, _) = stub(SourceId::Circl, Ok(Verdict::Known));
        let (b, calls) = stub(SourceId::VirusTotal, Ok(BAD));
        let engine = Engine::new(Default::default())
            .with_source(a, None)
            .with_source(b, None);
        assert_eq!(run(&engine).verdict, BAD);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn documents_never_leave_the_machine() {
        let (remote, sent) = stub(SourceId::VirusTotal, Ok(BAD));
        let (mut local, read) = stub(SourceId::Nsrl, Ok(Verdict::Unknown));
        local.remote = false;
        let engine = Engine::new(Default::default())
            .with_source(local, None)
            .with_source(remote, None);
        engine.lookup(&hash(), FileKind::Other);
        assert_eq!(sent.load(Ordering::SeqCst), 0);
        assert_eq!(read.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn errors_make_the_report_incomplete() {
        let (a, _) = stub(SourceId::Circl, Ok(Verdict::Known));
        let (b, _) = stub(SourceId::MalwareBazaar, Err(SourceError::Unauthorized));
        let report = run(&Engine::new(Default::default())
            .with_source(a, None)
            .with_source(b, None));
        assert!(!report.complete);
        assert_eq!(
            report.errors,
            vec![(SourceId::MalwareBazaar, SourceError::Unauthorized)]
        );
    }

    #[test]
    fn local_limit_prevents_the_call() {
        let (a, calls) = stub(SourceId::VirusTotal, Ok(Verdict::Unknown));
        let limiter = RateLimiter::in_memory(Limit {
            per_minute: 1,
            per_day: 9,
        });
        let engine = Engine::new(Default::default()).with_source(a, Some(limiter));
        assert!(run(&engine).complete);
        let second = run(&engine);
        assert!(matches!(second.errors[0].1, SourceError::RateLimited(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn server_429_blocks_further_calls() {
        let wait = Duration::from_secs(3600);
        let (a, calls) = stub(SourceId::VirusTotal, Err(SourceError::RateLimited(wait)));
        let limiter = RateLimiter::in_memory(Limit {
            per_minute: 9,
            per_day: 9,
        });
        let engine = Engine::new(Default::default()).with_source(a, Some(limiter));
        run(&engine);
        run(&engine);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn report_serialises_for_the_api() {
        let (a, _) = stub(SourceId::Circl, Ok(Verdict::Known));
        let (b, _) = stub(SourceId::MalwareBazaar, Err(SourceError::Unauthorized));
        let report = run(&Engine::new(Default::default())
            .with_source(a, None)
            .with_source(b, None));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["verdict"]["kind"], "known");
        assert_eq!(json["findings"][0]["source"], "circl");
        assert_eq!(json["errors"][0][1]["kind"], "unauthorized");
        assert_eq!(json["complete"], false);
    }

    #[test]
    fn unsupported_digests_are_skipped_without_error() {
        struct Sha256Only;
        impl Source for Sha256Only {
            fn id(&self) -> SourceId {
                SourceId::Circl
            }
            fn supports(&self, hash: &Hash) -> bool {
                hash.as_str().len() == 64
            }
            fn query(&self, _: &Hash) -> Result<Finding, SourceError> {
                panic!("must not be asked about an MD5")
            }
        }
        let engine = Engine::new(Default::default()).with_source(Sha256Only, None);
        let md5: Hash = "0".repeat(32).parse().unwrap();
        let report = engine.lookup(&md5, FileKind::Executable);
        assert!(report.errors.is_empty() && !report.complete);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nothing_is_sent_if_the_log_cannot_be_written() {
        let (a, calls) = stub(SourceId::VirusTotal, Ok(Verdict::Unknown));
        let engine = Engine::new(Default::default())
            .with_log(RequestLog::open("/dev/full".as_ref()).unwrap())
            .with_source(a, None);
        let report = run(&engine);
        assert!(matches!(report.errors[0].1, SourceError::Transport(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn prior_answers_are_not_asked_again() {
        let (a, calls) = stub(SourceId::Circl, Ok(Verdict::Known));
        let (b, vt_calls) = stub(SourceId::VirusTotal, Ok(Verdict::Unknown));
        let policy = EnginePolicy {
            skip_virustotal_for_known: true,
        };
        let engine = Engine::new(policy)
            .with_source(a, None)
            .with_source(b, None);
        let prior = vec![Finding::new(SourceId::Circl, Verdict::Known)];
        assert!(!engine.would_ask(&hash(), FileKind::Script, &prior));
        let report = engine.lookup_with_prior(&hash(), FileKind::Script, prior);
        assert_eq!(report.verdict, Verdict::Known);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(vt_calls.load(Ordering::SeqCst), 0);
        assert!(engine.would_ask(&hash(), FileKind::Script, &[]));
        let bad = [Finding::new(SourceId::Nsrl, BAD)];
        assert!(!engine.would_ask(&hash(), FileKind::Script, &bad));
    }

    #[test]
    fn every_attempt_is_logged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let (a, _) = stub(SourceId::VirusTotal, Ok(Verdict::Unknown));
        let limiter = RateLimiter::in_memory(Limit {
            per_minute: 1,
            per_day: 9,
        });
        let engine = Engine::new(Default::default())
            .with_log(RequestLog::open(&path).unwrap())
            .with_source(a, Some(limiter));
        run(&engine);
        run(&engine);
        let text = std::fs::read_to_string(path).unwrap();
        let outcomes: Vec<String> = text
            .lines()
            .map(|l| serde_json::from_str::<LogEntry>(l).unwrap().outcome)
            .collect();
        assert_eq!(outcomes, ["sent", "not_found", "rate_limited"]);
    }
}
