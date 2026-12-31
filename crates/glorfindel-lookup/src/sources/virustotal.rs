//! VirusTotal API v3, `GET /files/{hash}` only.
//!
//! There is no upload function here, on purpose.

use super::http::{Http, check, json};
use super::{Source, SourceError};
use crate::secrets::ApiKey;
use crate::{Digests, Finding, Hash, SourceId, Verdict};

/// Hash lookups against VirusTotal.
#[derive(Debug)]
pub struct VirusTotal {
    http: Http,
    key: ApiKey,
    malicious_threshold: u32,
}

impl VirusTotal {
    /// The production API.
    pub const URL: &'static str = "https://www.virustotal.com/api/v3";

    /// `malicious_threshold` engines must agree before a file is called malicious.
    pub fn new(http: Http, key: ApiKey, malicious_threshold: u32) -> Self {
        VirusTotal {
            http,
            key,
            malicious_threshold: malicious_threshold.max(1),
        }
    }

    fn parse(&self, body: &str) -> Result<Finding, SourceError> {
        let root = json(body)?;
        let attributes = &root["data"]["attributes"];
        let stats = &attributes["last_analysis_stats"];
        if !stats.is_object() {
            return Err(SourceError::Protocol("no last_analysis_stats".into()));
        }
        let count = |name: &str| stats[name].as_u64().unwrap_or(0).min(u32::MAX.into()) as u32;
        let (bad, odd) = (count("malicious"), count("suspicious"));
        // Timeouts and unsupported types are not opinions, so they don't count.
        let engines = bad
            .saturating_add(odd)
            .saturating_add(count("harmless"))
            .saturating_add(count("undetected"));
        let detections = bad.saturating_add(odd);
        let verdict = if bad >= self.malicious_threshold {
            Verdict::Malicious {
                detections,
                engines,
            }
        } else if detections > 0 {
            Verdict::Suspicious {
                detections,
                engines,
            }
        } else if engines > 0 {
            Verdict::NoDetections { engines }
        } else {
            Verdict::Unknown
        };
        let label = attributes["popular_threat_classification"]["suggested_threat_label"]
            .as_str()
            .map(str::to_owned);
        let digests = Digests::from_json(attributes, ["md5", "sha1", "sha256", "ssdeep"]);
        Ok(Finding {
            source: SourceId::VirusTotal,
            verdict,
            label,
            digests,
        })
    }
}

impl Source for VirusTotal {
    fn id(&self) -> SourceId {
        SourceId::VirusTotal
    }

    fn query(&self, hash: &Hash) -> Result<Finding, SourceError> {
        let path = format!("/files/{hash}");
        let reply = check(
            self.http
                .get(&path, Some(("x-apikey", self.key.expose())))?,
        )?;
        if reply.status == 404 {
            return Ok(Finding::new(self.id(), Verdict::Unknown));
        }
        self.parse(&reply.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vt() -> VirusTotal {
        VirusTotal::new(
            Http::new(VirusTotal::URL).unwrap(),
            ApiKey::new("k").unwrap(),
            3,
        )
    }

    fn body(malicious: u32, suspicious: u32, undetected: u32) -> String {
        format!(
            r#"{{"data":{{"attributes":{{"last_analysis_stats":{{"malicious":{malicious},
            "suspicious":{suspicious},"undetected":{undetected},"harmless":0,"timeout":5}}}}}}}}"#
        )
    }

    #[test]
    fn thresholds() {
        let cases = [
            (
                3,
                0,
                60,
                Verdict::Malicious {
                    detections: 3,
                    engines: 63,
                },
            ),
            (
                2,
                0,
                60,
                Verdict::Suspicious {
                    detections: 2,
                    engines: 62,
                },
            ),
            (
                0,
                9,
                60,
                Verdict::Suspicious {
                    detections: 9,
                    engines: 69,
                },
            ),
            (0, 0, 60, Verdict::NoDetections { engines: 60 }),
            (0, 0, 0, Verdict::Unknown),
        ];
        for (m, s, u, expected) in cases {
            assert_eq!(vt().parse(&body(m, s, u)).unwrap().verdict, expected);
        }
    }

    #[test]
    fn threshold_is_at_least_one() {
        let v = VirusTotal::new(
            Http::new(VirusTotal::URL).unwrap(),
            ApiKey::new("k").unwrap(),
            0,
        );
        let f = v.parse(&body(0, 0, 9)).unwrap();
        assert_eq!(f.verdict, Verdict::NoDetections { engines: 9 });
    }

    #[test]
    fn reads_the_threat_label() {
        let text = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":50},
            "popular_threat_classification":{"suggested_threat_label":"trojan.x"}}}}"#;
        assert_eq!(vt().parse(text).unwrap().label.as_deref(), Some("trojan.x"));
    }

    #[test]
    fn collects_equivalent_digests() {
        let text = format!(
            r#"{{"data":{{"attributes":{{"md5":"{}","ssdeep":"3:a:b",
            "last_analysis_stats":{{"undetected":1}}}}}}}}"#,
            "a".repeat(32)
        );
        let digests = vt().parse(&text).unwrap().digests;
        assert!(digests.md5.is_some() && digests.sha1.is_none());
        assert_eq!(digests.ssdeep.as_deref(), Some("3:a:b"));
    }

    #[test]
    fn missing_stats_is_not_a_clean_result() {
        for bad in ["{}", "[]", r#"{"data":{}}"#, "nope"] {
            assert!(
                matches!(vt().parse(bad), Err(SourceError::Protocol(_))),
                "{bad}"
            );
        }
    }
}
