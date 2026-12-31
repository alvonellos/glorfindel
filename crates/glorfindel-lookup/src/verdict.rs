//! What a source said, and how much that should worry us.

use serde::{Deserialize, Serialize};

use crate::{Hash, HashAlgo};

/// Which source produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, std::hash::Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceId {
    /// Local NIST NSRL reference set.
    Nsrl,
    /// CIRCL hashlookup.
    Circl,
    /// abuse.ch MalwareBazaar.
    MalwareBazaar,
    /// VirusTotal API v3.
    VirusTotal,
    /// Local ClamAV scanner.
    ClamAv,
    /// Hash lists downloaded in bulk and imported on this computer.
    HashList,
}

impl SourceId {
    /// Stable name used in config, logs and the credential store.
    pub fn name(self) -> &'static str {
        match self {
            SourceId::Nsrl => "nsrl",
            SourceId::Circl => "circl",
            SourceId::MalwareBazaar => "malwarebazaar",
            SourceId::VirusTotal => "virustotal",
            SourceId::ClamAv => "clamav",
            SourceId::HashList => "hashlist",
        }
    }
}

/// A source's opinion. Variants are ordered from least to most alarming, so the
/// overall verdict of several findings is simply their maximum.
///
/// There is deliberately no `Clean` variant.
///
/// ```
/// use glorfindel_lookup::Verdict;
/// let bad = Verdict::Malicious { detections: 3, engines: 70 };
/// assert!(bad > Verdict::Known);
/// assert!(Verdict::Known > Verdict::Unknown);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Verdict {
    /// The source has never seen the hash. This is not a clean bill of health.
    Unknown,
    /// Engines analysed it and none flagged it.
    NoDetections {
        /// How many engines gave a result.
        engines: u32,
    },
    /// Listed in a reference set of published software. Not proof of safety.
    Known,
    /// Flagged, but below the malicious threshold.
    Suspicious {
        /// Engines that flagged it.
        detections: u32,
        /// Engines that gave a result.
        engines: u32,
    },
    /// Known malware.
    Malicious {
        /// Engines that flagged it (1 for single-signature sources).
        detections: u32,
        /// Engines that gave a result.
        engines: u32,
    },
}

/// Other digests a source knows for the same file. These feed the equivalency
/// database (SHA-256 <-> SHA-1 <-> MD5 <-> ssdeep).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Digests {
    /// MD5, if reported.
    pub md5: Option<Hash>,
    /// SHA-1, if reported.
    pub sha1: Option<Hash>,
    /// SHA-256, if reported.
    pub sha256: Option<Hash>,
    /// Fuzzy hash, if reported. Kept as text: it is not hex.
    pub ssdeep: Option<String>,
}

impl Digests {
    /// Read the four values from a JSON object using a source's key names.
    /// A value of the wrong length or alphabet is dropped, not trusted.
    pub(crate) fn from_json(object: &serde_json::Value, keys: [&str; 4]) -> Self {
        let hex = |key: &str, algo| {
            let parsed = object[key].as_str()?.parse::<Hash>().ok()?;
            (parsed.algo() == algo).then_some(parsed)
        };
        Digests {
            md5: hex(keys[0], HashAlgo::Md5),
            sha1: hex(keys[1], HashAlgo::Sha1),
            sha256: hex(keys[2], HashAlgo::Sha256),
            ssdeep: object[keys[3]].as_str().map(str::to_owned),
        }
    }

    /// Fill gaps from `other`; values already present are kept.
    pub fn merge(&mut self, other: &Digests) {
        self.md5 = self.md5.take().or_else(|| other.md5.clone());
        self.sha1 = self.sha1.take().or_else(|| other.sha1.clone());
        self.sha256 = self.sha256.take().or_else(|| other.sha256.clone());
        self.ssdeep = self.ssdeep.take().or_else(|| other.ssdeep.clone());
    }
}

/// One source's answer about one hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Who said it.
    pub source: SourceId,
    /// What they said.
    pub verdict: Verdict,
    /// Signature, family or product name, when the source gives one.
    pub label: Option<String>,
    /// Other digests of the same file.
    #[serde(default)]
    pub digests: Digests,
}

impl Finding {
    /// A finding with no label and no extra digests.
    pub fn new(source: SourceId, verdict: Verdict) -> Self {
        Finding {
            source,
            verdict,
            label: None,
            digests: Digests::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order() {
        let ladder = [
            Verdict::Unknown,
            Verdict::NoDetections { engines: 70 },
            Verdict::Known,
            Verdict::Suspicious {
                detections: 1,
                engines: 70,
            },
            Verdict::Malicious {
                detections: 1,
                engines: 1,
            },
        ];
        assert!(ladder.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn source_names_match_serde() {
        use SourceId::*;
        for s in [Nsrl, Circl, MalwareBazaar, VirusTotal, ClamAv, HashList] {
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", s.name())
            );
        }
    }

    #[test]
    fn digests_are_validated_by_length() {
        let object = serde_json::json!({
            "m": "A".repeat(32), "s1": "b".repeat(64), "s2": "not hex", "f": "3:ab:cd"
        });
        let d = Digests::from_json(&object, ["m", "s1", "s2", "f"]);
        assert_eq!(d.md5.unwrap().as_str(), "a".repeat(32));
        assert_eq!(d.sha1, None);
        assert_eq!(d.sha256, None);
        assert_eq!(d.ssdeep.as_deref(), Some("3:ab:cd"));
    }

    #[test]
    fn merge_fills_gaps_without_overwriting() {
        let hash = |c: &str| c.repeat(32).parse::<Hash>().ok();
        let mut mine = Digests {
            md5: hash("1"),
            ..Default::default()
        };
        let theirs = Digests {
            md5: hash("2"),
            ssdeep: Some("x".into()),
            ..Default::default()
        };
        mine.merge(&theirs);
        assert_eq!(mine.md5, hash("1"));
        assert_eq!(mine.ssdeep.as_deref(), Some("x"));
    }

    #[test]
    fn findings_round_trip_as_json() {
        let f = Finding {
            source: SourceId::VirusTotal,
            verdict: Verdict::Malicious {
                detections: 5,
                engines: 72,
            },
            label: Some("trojan".into()),
            digests: Digests::default(),
        };
        let json = serde_json::to_string(&f).unwrap();
        assert_eq!(serde_json::from_str::<Finding>(&json).unwrap(), f);
    }
}
