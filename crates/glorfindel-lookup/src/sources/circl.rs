//! CIRCL hashlookup: is this a file from published software? No key needed.
//! It includes NSRL data, so it doubles as an online NSRL.

use super::http::{Http, check, json};
use super::{Source, SourceError};
use crate::{Digests, Finding, Hash, SourceId, Verdict};

/// Hash lookups against CIRCL hashlookup.
#[derive(Debug)]
pub struct Circl {
    http: Http,
}

impl Circl {
    /// The public service.
    pub const URL: &'static str = "https://hashlookup.circl.lu";

    /// Wrap a client.
    pub fn new(http: Http) -> Self {
        Circl { http }
    }

    fn parse(body: &str) -> Result<Finding, SourceError> {
        let root = json(body)?;
        let name = root["FileName"].as_str().map(str::to_owned);
        // Some entries are flagged by the feed they came from.
        let (verdict, label) = match root["KnownMalicious"].as_str() {
            Some(feed) => (
                Verdict::Malicious {
                    detections: 1,
                    engines: 1,
                },
                Some(feed.to_owned()),
            ),
            None if root.is_object() => (Verdict::Known, name),
            None => return Err(SourceError::Protocol("expected an object".into())),
        };
        let digests = Digests::from_json(&root, ["MD5", "SHA-1", "SHA-256", "SSDEEP"]);
        Ok(Finding {
            source: SourceId::Circl,
            verdict,
            label,
            digests,
        })
    }
}

impl Source for Circl {
    fn id(&self) -> SourceId {
        SourceId::Circl
    }

    fn query(&self, hash: &Hash) -> Result<Finding, SourceError> {
        let path = format!("/lookup/{}/{hash}", hash.algo().name());
        let reply = check(self.http.get(&path, None)?)?;
        if reply.status == 404 {
            return Ok(Finding::new(self.id(), Verdict::Unknown));
        }
        Self::parse(&reply.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_files_are_known_not_clean() {
        let f = Circl::parse(r#"{"FileName":"ls","db":"nsrl"}"#).unwrap();
        assert_eq!(f.verdict, Verdict::Known);
        assert_eq!(f.label.as_deref(), Some("ls"));
    }

    #[test]
    fn known_malicious_wins_over_known() {
        let f = Circl::parse(r#"{"FileName":"x","KnownMalicious":"feed"}"#).unwrap();
        assert_eq!(
            f.verdict,
            Verdict::Malicious {
                detections: 1,
                engines: 1
            }
        );
        assert_eq!(f.label.as_deref(), Some("feed"));
    }

    #[test]
    fn reads_every_digest_circl_reports() {
        let body = format!(
            r#"{{"MD5":"{}","SHA-1":"{}","SHA-256":"{}","SSDEEP":"3:q:r"}}"#,
            "A".repeat(32),
            "B".repeat(40),
            "C".repeat(64)
        );
        let digests = Circl::parse(&body).unwrap().digests;
        assert_eq!(digests.md5.unwrap().as_str(), "a".repeat(32));
        assert_eq!(digests.sha1.unwrap().as_str(), "b".repeat(40));
        assert_eq!(digests.sha256.unwrap().as_str(), "c".repeat(64));
        assert_eq!(digests.ssdeep.as_deref(), Some("3:q:r"));
    }

    #[test]
    fn non_objects_are_errors() {
        for body in ["[]", "1", "\"x\"", "oops"] {
            assert!(Circl::parse(body).is_err(), "{body}");
        }
    }
}
