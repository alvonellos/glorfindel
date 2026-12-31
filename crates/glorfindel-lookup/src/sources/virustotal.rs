//! VirusTotal API v3, `GET /files/{hash}` only.
//!
//! There is no upload function here, on purpose.

use super::http::{Http, check, json};
use super::{Source, SourceError};
use crate::secrets::ApiKey;
use crate::{Digests, Finding, Hash, SourceId, Verdict};

/// Today's allowance as VirusTotal counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    /// Requests used today.
    pub used: u32,
    /// Requests allowed per day.
    pub allowed: u32,
}

/// Hash lookups against VirusTotal.
#[derive(Debug, Clone)]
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

    /// Ask how much of the daily allowance is used. VirusTotal documents this
    /// call as not consuming quota. The endpoint takes the key in the path, so
    /// errors are stripped of the address before they are returned.
    pub fn quota(&self) -> Result<Quota, SourceError> {
        let key = self.key.expose();
        if !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(SourceError::Unauthorized);
        }
        let path = format!("/users/{key}/overall_quotas");
        let reply = self
            .http
            .get(&path, Some(("x-apikey", key)))
            .map_err(|_| SourceError::Transport("quota request failed".into()))?;
        let reply = check(reply)?;
        Self::parse_quota(&reply.body)
    }

    fn parse_quota(body: &str) -> Result<Quota, SourceError> {
        let root = json(body)?;
        let daily = &root["data"]["api_requests_daily"]["user"];
        let number = |name: &str| {
            daily[name]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| SourceError::Protocol(format!("quota reply has no {name}")))
        };
        Ok(Quota {
            used: number("used")?,
            allowed: number("allowed")?,
        })
    }

    /// Send a whole file. Only [`crate::submit`] may call this.
    pub(crate) fn send_file(&self, name: &str, contents: &[u8]) -> Result<String, SourceError> {
        // A fixed boundary that the contents do not contain.
        let mut boundary = String::from("glorfindel-boundary");
        while contents
            .windows(boundary.len())
            .any(|w| w == boundary.as_bytes())
        {
            boundary.push('x');
        }
        // The name goes into a header line, so keep only harmless characters.
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || ".-_".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; \
             filename=\"{safe}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(contents);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let reply = check(self.http.post_bytes(
            "/files",
            ("x-apikey", self.key.expose()),
            &format!("multipart/form-data; boundary={boundary}"),
            &body,
        )?)?;
        json(&reply.body)?["data"]["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| SourceError::Protocol("upload reply has no analysis id".into()))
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
            // Seen but not analysed. An error records nothing, so it is asked
            // again instead of being filed as never seen.
            return Err(SourceError::Protocol("not analysed yet".into()));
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
        ];
        for (m, s, u, expected) in cases {
            assert_eq!(vt().parse(&body(m, s, u)).unwrap().verdict, expected);
        }
    }

    #[test]
    fn no_engine_results_is_not_recorded_as_an_answer() {
        assert!(matches!(
            vt().parse(&body(0, 0, 0)),
            Err(SourceError::Protocol(_))
        ));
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
    fn reads_the_daily_quota_or_says_it_cannot() {
        let text = r#"{"data":{"api_requests_daily":{"user":{"used":12,"allowed":500}}}}"#;
        let quota = VirusTotal::parse_quota(text).unwrap();
        assert_eq!((quota.used, quota.allowed), (12, 500));
        for bad in [
            "{}",
            r#"{"data":{"api_requests_daily":{"user":{"used":1}}}}"#,
        ] {
            assert!(VirusTotal::parse_quota(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_key_that_could_change_the_path_is_never_put_in_it() {
        let v = VirusTotal::new(
            Http::new(VirusTotal::URL).unwrap(),
            ApiKey::new("../x").unwrap(),
            3,
        );
        assert_eq!(v.quota(), Err(SourceError::Unauthorized));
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
