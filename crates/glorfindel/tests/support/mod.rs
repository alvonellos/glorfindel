//! A fake VirusTotal, MalwareBazaar and CIRCL on this computer.
//!
//! NOTE(2026-12-31, Claude): the owner asked for a fake API to test against.
//! It answers with the shapes the real services use and keeps every request,
//! so that a test can show exactly what would have left the computer.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};

/// VirusTotal's own count of the daily allowance. Its address holds the key.
pub const QUOTA: &str = "GET /virustotal/users/dummy-key/overall_quotas";

/// One request as it arrived.
#[derive(Clone, Debug)]
pub struct Seen {
    /// Method and path, such as `GET /circl/lookup/sha256/...`.
    pub line: String,
    /// Header names in lower case, with their values.
    pub headers: Vec<(String, String)>,
    /// The body, which is empty for a GET.
    pub body: String,
}

#[derive(Default)]
struct State {
    malware: HashSet<String>,
    seen: Vec<Seen>,
    broken: bool,
}

/// The running fake. It serves until the test process ends.
#[derive(Clone)]
pub struct Fake {
    /// What `GLORFINDEL_FAKE_SERVICES` should be.
    pub url: String,
    state: Arc<Mutex<State>>,
}

impl Fake {
    /// Start listening on a free port.
    pub fn start() -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fake = Fake {
            url: format!("http://{}", listener.local_addr().unwrap()),
            state: Arc::default(),
        };
        let served = fake.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                served.answer(stream);
            }
        });
        fake
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Make every service call this SHA-256 malware.
    pub fn add_malware(&self, sha256: &str) {
        self.state().malware.insert(sha256.to_owned());
    }

    /// Answer everything with a server error from now on, or stop doing so.
    pub fn set_broken(&self, broken: bool) {
        self.state().broken = broken;
    }

    /// Every request so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.state().seen.clone()
    }

    fn answer(&self, mut stream: TcpStream) {
        let Some(request) = read(&stream) else { return };
        let mut state = self.state();
        let bad = hashes(&request).iter().any(|h| state.malware.contains(h));
        let (status, body) = match () {
            () if state.broken => (500, "{}"),
            () => reply(&request.line, bad),
        };
        state.seen.push(request);
        drop(state);
        let _ = write!(
            stream,
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }
}

fn reply(line: &str, bad: bool) -> (u16, &'static str) {
    if line == "POST /malwarebazaar/" {
        // Left unknown on purpose, so that the later services are asked too.
        (200, r#"{"query_status":"hash_not_found"}"#)
    } else if line.starts_with("GET /circl/lookup/sha256/") {
        (404, r#"{"message":"Non existing SHA-256"}"#)
    } else if line.starts_with("GET /virustotal/files/") {
        if bad {
            let hit = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":40,"undetected":30},"popular_threat_classification":{"suggested_threat_label":"test.sample"}}}}"#;
            (200, hit)
        } else {
            (404, r#"{"error":{"code":"NotFoundError"}}"#)
        }
    } else if line == QUOTA {
        let quota = r#"{"data":{"api_requests_daily":{"user":{"used":0,"allowed":500}}}}"#;
        (200, quota)
    } else {
        (400, "{}")
    }
}

fn read(stream: &TcpStream) -> Option<Seen> {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    reader.read_line(&mut first).ok()?;
    let line = first.trim().strip_suffix(" HTTP/1.1")?.to_owned();
    let mut headers = Vec::new();
    loop {
        let mut text = String::new();
        reader.read_line(&mut text).ok()?;
        let Some((name, value)) = text.trim().split_once(':') else {
            break;
        };
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    let length = headers.iter().find(|(name, _)| name == "content-length");
    let mut body = vec![0; length.map_or(0, |(_, n)| n.parse().unwrap())];
    reader.read_exact(&mut body).ok()?;
    Some(Seen {
        line,
        headers,
        body: String::from_utf8(body).ok()?,
    })
}

/// Every SHA-256 in a request.
pub fn hashes(request: &Seen) -> Vec<String> {
    let text = format!("{} {}", request.line, request.body);
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
        .collect()
}

/// Say what a request holds beyond one hash and the fixed parts of the real
/// protocol. `None` means that nothing else left the computer.
pub fn leak(request: &Seen) -> Option<String> {
    let found = hashes(request);
    if request.line == QUOTA && request.body.is_empty() {
        return odd_header(request);
    }
    let [hash] = found.as_slice() else {
        return Some(format!("{} hashes in {request:?}", found.len()));
    };
    let shape = (
        request.line.replace(hash, "#"),
        request.body.replace(hash, "#"),
    );
    let known = [
        ("POST /malwarebazaar/", "query=get_info&hash=#"),
        ("GET /circl/lookup/sha256/#", ""),
        ("GET /virustotal/files/#", ""),
    ];
    if !known.contains(&(&shape.0, &shape.1)) {
        return Some(format!("unexpected request {shape:?}"));
    }
    odd_header(request)
}

fn odd_header(request: &Seen) -> Option<String> {
    let fixed = |(name, value): &&(String, String)| match name.as_str() {
        "accept" => value == "*/*",
        "accept-encoding" => value == "gzip",
        "content-length" => *value == request.body.len().to_string(),
        "content-type" => value.starts_with("application/x-www-form-urlencoded"),
        "host" => value.starts_with("127.0.0.1:"),
        "user-agent" => value == "glorfindel-lookup",
        "auth-key" | "x-apikey" => value == "dummy-key",
        _ => false,
    };
    let odd = request.headers.iter().find(|header| !fixed(header));
    odd.map(|(name, value)| format!("unexpected header {name}: {value}"))
}
