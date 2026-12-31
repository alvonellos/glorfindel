//! End to end over real HTTP against a fake server on loopback, so no quota is
//! spent and we can check exactly which bytes would leave the machine.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{Receiver, channel};

use glorfindel_lookup::secrets::ApiKey;
use glorfindel_lookup::sources::{Circl, Http, MalwareBazaar, Source, SourceError, VirusTotal};
use glorfindel_lookup::submit::{Consent, upload};
use glorfindel_lookup::{Engine, FileKind, Hash, Limit, RateLimiter, Verdict};

/// Serve the canned replies in order; report each request (head and body).
fn serve(replies: Vec<(u16, &'static str, &'static str)>) -> (Http, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for (status, extra_header, body) in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut head, mut length) = (String::new(), 0usize);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
                head.push_str(&line);
            }
            let mut sent = vec![0; length];
            reader.read_exact(&mut sent).unwrap();
            head.push_str(&String::from_utf8_lossy(&sent));
            let _ = tx.send(head);
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\n{extra_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (Http::new(&url).unwrap(), rx)
}

fn hash() -> Hash {
    "f".repeat(64).parse().unwrap()
}

fn key() -> ApiKey {
    ApiKey::new("test-key").unwrap()
}

const HIT: &str =
    r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":40,"undetected":30}}}}"#;

#[test]
fn virustotal_sends_a_get_with_the_hash_and_key_only() {
    let (http, seen) = serve(vec![(200, "", HIT)]);
    let finding = VirusTotal::new(http, key(), 3).query(&hash()).unwrap();
    assert_eq!(
        finding.verdict,
        Verdict::Malicious {
            detections: 40,
            engines: 70
        }
    );
    let request = seen.recv().unwrap();
    assert!(request.starts_with(&format!("GET /files/{} HTTP/1.1", hash())));
    assert!(request.to_ascii_lowercase().contains("x-apikey: test-key"));
    assert!(!request.to_ascii_lowercase().contains("content-length"));
}

#[test]
fn virustotal_404_is_unknown() {
    let (http, _seen) = serve(vec![(404, "", r#"{"error":{"code":"NotFoundError"}}"#)]);
    let finding = VirusTotal::new(http, key(), 3).query(&hash()).unwrap();
    assert_eq!(finding.verdict, Verdict::Unknown);
}

#[test]
fn error_statuses_are_errors() {
    let (http, _seen) = serve(vec![
        (401, "", "{}"),
        (429, "Retry-After: 90\r\n", "{}"),
        (500, "", "{}"),
    ]);
    let vt = VirusTotal::new(http, key(), 3);
    assert_eq!(vt.query(&hash()), Err(SourceError::Unauthorized));
    let wait = std::time::Duration::from_secs(90);
    assert_eq!(vt.query(&hash()), Err(SourceError::RateLimited(wait)));
    assert!(matches!(vt.query(&hash()), Err(SourceError::Protocol(_))));
}

#[test]
fn redirects_are_not_followed_with_the_key() {
    let (thief, stolen) = serve(vec![(200, "", HIT)]);
    drop(thief);
    let (http, _seen) = serve(vec![(302, "Location: http://127.0.0.1:1/steal\r\n", "")]);
    let result = VirusTotal::new(http, key(), 3).query(&hash());
    assert_eq!(result, Err(SourceError::Protocol("HTTP 302".into())));
    assert!(stolen.try_recv().is_err());
}

#[test]
fn malwarebazaar_posts_the_documented_form() {
    let (http, seen) = serve(vec![(200, "", r#"{"query_status":"hash_not_found"}"#)]);
    let finding = MalwareBazaar::new(http, key()).query(&hash()).unwrap();
    assert_eq!(finding.verdict, Verdict::Unknown);
    let request = seen.recv().unwrap();
    assert!(request.starts_with("POST / HTTP/1.1"));
    assert!(request.to_ascii_lowercase().contains("auth-key: test-key"));
    assert!(request.ends_with(&format!("query=get_info&hash={}", hash())));
}

#[test]
fn malwarebazaar_404_is_an_error_not_a_miss() {
    let (http, _seen) = serve(vec![(404, "", "")]);
    assert!(MalwareBazaar::new(http, key()).query(&hash()).is_err());
}

#[test]
fn circl_uses_the_algorithm_in_the_path_and_sends_no_key() {
    let (http, seen) = serve(vec![(404, "", ""), (200, "", r#"{"FileName":"ls"}"#)]);
    let circl = Circl::new(http);
    let md5: Hash = "1".repeat(32).parse().unwrap();
    assert_eq!(circl.query(&md5).unwrap().verdict, Verdict::Unknown);
    assert_eq!(circl.query(&hash()).unwrap().verdict, Verdict::Known);
    let first = seen.recv().unwrap();
    assert!(first.starts_with(&format!("GET /lookup/md5/{md5} ")));
    assert!(!first.contains("test-key"));
    assert!(seen.recv().unwrap().starts_with("GET /lookup/sha256/"));
}

#[test]
fn whole_chain_respects_quota_and_file_kind() {
    let (circl, _a) = serve(vec![(404, "", ""), (404, "", "")]);
    let (vt, b) = serve(vec![(200, "", HIT)]);
    let limit = Limit {
        per_minute: 1,
        per_day: 1,
    };
    let engine = Engine::new(Default::default())
        .with_source(Circl::new(circl), None)
        .with_source(
            VirusTotal::new(vt, key(), 3),
            Some(RateLimiter::in_memory(limit)),
        );

    let skipped = engine.lookup(&hash(), FileKind::Other);
    assert!(skipped.findings.is_empty() && !skipped.complete);

    let first = engine.lookup(&hash(), FileKind::Script);
    assert!(matches!(first.verdict, Verdict::Malicious { .. }));

    let second = engine.lookup(&hash(), FileKind::Script);
    assert_eq!(second.verdict, Verdict::Unknown);
    assert!(!second.complete);
    assert_eq!(b.try_iter().count(), 1);
}

#[test]
fn digests_from_different_sources_are_combined() {
    let md5 = "0123456789abcdef0123456789abcdef";
    let sha1 = "0123456789abcdef0123456789abcdef01234567";
    let circl_body: &'static str =
        Box::leak(format!(r#"{{"FileName":"a","MD5":"{md5}"}}"#).into_boxed_str());
    let vt_body: &'static str = Box::leak(
        format!(
            r#"{{"data":{{"attributes":{{"sha1":"{sha1}",
            "last_analysis_stats":{{"undetected":9}}}}}}}}"#
        )
        .into_boxed_str(),
    );
    let (circl, _a) = serve(vec![(200, "", circl_body)]);
    let (vt, _b) = serve(vec![(200, "", vt_body)]);
    let policy = glorfindel_lookup::EnginePolicy {
        skip_virustotal_for_known: false,
    };
    let report = Engine::new(policy)
        .with_source(Circl::new(circl), None)
        .with_source(VirusTotal::new(vt, key(), 3), None)
        .lookup(&hash(), FileKind::Executable);
    assert_eq!(report.verdict, Verdict::Known);
    assert_eq!(report.digests.md5.unwrap().as_str(), md5);
    assert_eq!(report.digests.sha1.unwrap().as_str(), sha1);
}

#[test]
fn oversized_replies_are_refused() {
    let huge: &'static str = Box::leak("x".repeat(5 * 1024 * 1024).into_boxed_str());
    let (http, _seen) = serve(vec![(200, "", huge)]);
    let result = Circl::new(http).query(&hash());
    assert!(matches!(result, Err(SourceError::Transport(_))));
}

#[test]
fn an_upload_is_one_multipart_post_with_a_harmless_name() {
    let (http, seen) = serve(vec![(200, "", r#"{"data":{"id":"an-1"}}"#)]);
    let vt = VirusTotal::new(http, key(), 3);
    let consent = Consent::from_typed("upload").unwrap();
    let id = upload(&vt, "a\"\r\nX: 1.sh", b"#!/bin/sh\n", consent).unwrap();
    assert_eq!(id, "an-1");
    let request = seen.recv().unwrap();
    assert!(request.starts_with("POST /files HTTP/1.1"));
    assert!(request.contains("filename=\"a___X__1.sh\""), "{request}");
    assert!(request.contains("#!/bin/sh\n"));
}

#[test]
fn quota_is_read_from_the_user_endpoint() {
    let body = r#"{"data":{"api_requests_daily":{"user":{"used":3,"allowed":500}}}}"#;
    let (http, seen) = serve(vec![(200, "", body)]);
    let quota = VirusTotal::new(http, key(), 3).quota();
    assert_eq!(quota.map(|q| q.used), Ok(3));
    assert!(
        seen.recv()
            .unwrap()
            .starts_with("GET /users/test-key/overall_quotas ")
    );
}
