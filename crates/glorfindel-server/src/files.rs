//! How the engine's records read on the wire.
// 2026-12-31 Claude (for alvonellos): the columns the file list asks for.
use std::collections::BTreeSet;

use glorfindel_api::{FileRecord, SourceOpinion, Verdict};
use glorfindel_core::{
    index::{FileRecord as Record, Index},
    meta::Millis,
    paths::decode,
    verdict::{Opinion, State, worst},
};
use glorfindel_quarantine::{Finding, Verdict as Flag};

/// How the engine's opinions read on the wire. No opinion ever becomes "good".
pub(crate) fn verdict(states: impl IntoIterator<Item = State>, on_record: bool) -> Verdict {
    match worst(states) {
        Some(State::Malicious) => Verdict::KnownBad,
        Some(State::Suspicious) => Verdict::Suspicious,
        Some(State::Known) => Verdict::KnownSoftware,
        Some(State::NoDetections) => Verdict::NoDetections,
        Some(State::NotFound) | None if on_record => Verdict::SeenBefore,
        Some(State::NotFound) | None => Verdict::Unknown,
    }
}

fn seconds(millis: Millis) -> Option<u64> {
    u64::try_from(millis).ok().map(|m| m / 1000)
}

/// Splits a detail such as `3 of 72 engines Trojan.X` into the engine count and
/// the name; either may be missing.
fn read_detail(detail: &str) -> (Option<u32>, &str) {
    let mut words = detail.splitn(5, ' ');
    let count = words.next().and_then(|w| w.parse().ok());
    let of = words.next() == Some("of");
    let total = words.next().is_some_and(|w| w.parse::<u32>().is_ok());
    let engines = words.next() == Some("engines");
    match count {
        Some(n) if of && total && engines => (Some(n), words.next().unwrap_or("").trim()),
        _ => (None, detail.trim()),
    }
}

/// Engine hits (or bad sources) and the names they give.
fn hits_and_names(opinions: &[Opinion]) -> (u32, Vec<String>) {
    let bad = opinions
        .iter()
        .filter(|o| matches!(o.state, State::Malicious | State::Suspicious));
    let (mut engines, mut sources) = (0, 0);
    let mut names = BTreeSet::new();
    for opinion in bad {
        let (count, name) = read_detail(&opinion.detail);
        engines = engines.max(count.unwrap_or(0));
        sources += 1;
        if !name.is_empty() {
            names.insert(name.to_owned());
        }
    }
    (engines.max(sources), names.into_iter().collect())
}

fn wire(index: &Index, node: &str, record: Record) -> glorfindel_core::Result<FileRecord> {
    let mut file = FileRecord {
        path: decode(&record.path).to_string_lossy().into_owned(),
        node: node.to_owned(),
        last_seen: seconds(record.recorded),
        ..FileRecord::default()
    };
    if let Some(meta) = record.meta {
        file.created = meta.created.and_then(seconds);
        file.modified = meta.modified.and_then(seconds);
        file.accessed = meta.accessed.and_then(seconds);
    }
    let Some(content) = record.content else {
        return Ok(file);
    };
    let digests = content.digests;
    let opinions = index.opinions(&digests.sha256)?;
    file.sources = opinions
        .iter()
        .map(|o| SourceOpinion {
            source: o.source.clone(),
            verdict: verdict([o.state], true),
            detail: o.detail.clone(),
        })
        .collect();
    file.verdict = verdict(opinions.iter().map(|o| o.state), true);
    (file.hits, file.virus_names) = hits_and_names(&opinions);
    file.seen = index.by_hash(&digests.sha256)?.len() as u64;
    file.sha256 = Some(digests.sha256);
    file.sha1 = Some(digests.sha1);
    file.md5 = Some(digests.md5);
    file.ssdeep = digests.ssdeep;
    file.mime = Some(content.mime);
    Ok(file)
}

pub(crate) fn wire_all(
    index: &Index,
    node: &str,
    records: Vec<Record>,
) -> glorfindel_core::Result<Vec<FileRecord>> {
    records.into_iter().map(|r| wire(index, node, r)).collect()
}

/// Detected files as the quarantine takes them.
pub(crate) fn findings(
    index: &Index,
    records: Vec<Record>,
) -> glorfindel_core::Result<Vec<Finding>> {
    let mut found = Vec::new();
    for record in records {
        let Some(content) = &record.content else {
            continue;
        };
        let sha256 = content.digests.sha256.clone();
        let opinions = index.opinions(&sha256)?;
        let Some(worst) = opinions.iter().max_by_key(|o| o.state) else {
            continue;
        };
        let flag = match worst.state {
            State::Malicious => Flag::Bad,
            State::Suspicious => Flag::Suspicious,
            _ => continue,
        };
        // Both ways into the quarantine list must score alike, or the rule would
        // tick a file in one and not in the other.
        let score = glorfindel_core::score::score(&record, &opinions);
        let finding = Finding::new(
            decode(&record.path),
            sha256,
            flag,
            worst.source.clone(),
            worst.detail.clone(),
        );
        found.push(finding.with_score(score));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opinion(source: &str, state: State, detail: &str) -> Opinion {
        Opinion {
            sha256: "a".repeat(64),
            source: source.into(),
            state,
            detail: detail.into(),
            license: String::new(),
            checked: 0,
        }
    }

    #[test]
    fn no_opinion_ever_reads_as_safe() {
        use State::*;
        let cases = [
            (vec![], false, Verdict::Unknown),
            (vec![], true, Verdict::SeenBefore),
            (vec![NotFound], false, Verdict::Unknown),
            (vec![NotFound], true, Verdict::SeenBefore),
            (vec![Known], true, Verdict::KnownSoftware),
            (vec![NoDetections], true, Verdict::NoDetections),
            (vec![Known, Suspicious], true, Verdict::Suspicious),
            (vec![Known, Malicious], false, Verdict::KnownBad),
        ];
        for (states, on_record, expected) in cases {
            let got = verdict(states.clone(), on_record);
            assert_eq!(got, expected, "{states:?} {on_record}");
        }
    }

    #[test]
    fn details_split_into_counts_and_names() {
        let cases = [
            ("3 of 72 engines Trojan.X", (Some(3), "Trojan.X")),
            ("3 of 72 engines", (Some(3), "")),
            ("Emotet", (None, "Emotet")),
            ("2 bad things", (None, "2 bad things")),
            ("", (None, "")),
        ];
        for (detail, expected) in cases {
            assert_eq!(read_detail(detail), expected, "{detail}");
        }
    }

    #[test]
    fn only_bad_opinions_count_as_hits_or_names() {
        let opinions = [
            opinion("virustotal", State::Malicious, "40 of 70 engines Emotet"),
            opinion("malwarebazaar", State::Malicious, "Emotet"),
            opinion("circl", State::Known, "notepad.exe"),
        ];
        assert_eq!(hits_and_names(&opinions), (40, vec!["Emotet".to_string()]));
        let two = [
            opinion("a", State::Suspicious, ""),
            opinion("b", State::Malicious, "Worm"),
        ];
        assert_eq!(hits_and_names(&two), (2, vec!["Worm".to_string()]));
        assert_eq!(hits_and_names(&[]), (0, Vec::new()));
    }

    #[test]
    fn times_before_1970_are_dropped() {
        assert_eq!(seconds(-1), None);
        assert_eq!(seconds(5_999), Some(5));
    }
}
