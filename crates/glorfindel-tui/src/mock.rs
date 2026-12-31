//! A pretend scanner that speaks the real API.
//!
//! 2026-12-31 Claude (for alvonellos): `--mock` runs the API server on a random
//! loopback port with invented files, so the interface can be tried and tested
//! over the same wire as the real thing. Nothing on disk is read.

use std::net::SocketAddr;
use std::sync::Arc;

use glorfindel_api::{
    Backend, FileRecord, MemoryBackend, Quota, ScanRequest, SourceOpinion, Token, Verdict, http,
};

/// A running pretend server. It stops when dropped.
pub struct MockServer {
    /// Where it listens.
    pub addr: SocketAddr,
    /// The token it accepts.
    pub token: Token,
    /// Add to this to change what it reports.
    pub backend: Arc<MemoryBackend>,
    _runtime: tokio::runtime::Runtime,
}

fn pretend(path: &str, seed: u8, verdict: Verdict, detail: &str) -> FileRecord {
    FileRecord {
        path: path.to_string(),
        sha256: Some(format!("{seed:02x}").repeat(32)),
        sha1: None,
        md5: None,
        ssdeep: None,
        mime: Some("application/vnd.microsoft.portable-executable".to_string()),
        verdict,
        sources: vec![SourceOpinion {
            source: "virustotal".to_string(),
            verdict,
            detail: detail.to_string(),
        }],
        node: "local".to_string(),
        ..FileRecord::default()
    }
}

impl MockServer {
    /// Starts it with one finished scan.
    pub fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let backend = Arc::new(MemoryBackend::new());
        let token = Token::generate()?;
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
        let addr = listener.local_addr()?;
        backend.set_quotas(vec![Quota {
            source: "virustotal".to_string(),
            used_today: 7,
            used_last_minute: 1,
            daily_limit: Some(500),
            per_minute_limit: Some(4),
        }]);
        runtime.block_on(async {
            let scan = backend
                .start_scan(ScanRequest::new(["C:/Users/demo"]))
                .await?;
            for file in [
                pretend(
                    "C:/Users/demo/Downloads/invoice.pdf.exe",
                    1,
                    Verdict::KnownBad,
                    "58 of 72 engines",
                ),
                pretend(
                    "C:/Users/demo/AppData/updater.exe",
                    2,
                    Verdict::Suspicious,
                    "6 of 70 engines",
                ),
                pretend(
                    "C:/Program Files/7-Zip/7z.exe",
                    3,
                    Verdict::NoDetections,
                    "0 of 71 engines",
                ),
            ] {
                backend.add_file(scan.id, file)?;
            }
            backend.finish(scan.id)
        })?;
        runtime.spawn(http::serve(listener, backend.clone(), token.clone()));
        Ok(MockServer {
            addr,
            token,
            backend,
            _runtime: runtime,
        })
    }
}
