//! Helpers shared by the integration tests.
#![allow(dead_code)]
use std::{net::SocketAddr, sync::Arc};

use glorfindel_api::{FileRecord, MemoryBackend, Token, Verdict, http, socket};
use tokio::net::TcpListener;

pub struct Server {
    pub http: SocketAddr,
    pub socket: SocketAddr,
    pub backend: Arc<MemoryBackend>,
    pub token: Token,
}

pub async fn server() -> Server {
    let backend = Arc::new(MemoryBackend::new());
    let token = Token::generate().unwrap();
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (http_addr, socket_addr) = (web.local_addr().unwrap(), raw.local_addr().unwrap());
    tokio::spawn(http::serve(web, backend.clone(), token.clone()));
    tokio::spawn(socket::serve(raw, backend.clone(), token.clone()));
    Server {
        http: http_addr,
        socket: socket_addr,
        backend,
        token,
    }
}

pub fn file(path: &str, verdict: Verdict) -> FileRecord {
    FileRecord {
        path: path.into(),
        sha256: Some("d".repeat(64)),
        sha1: None,
        md5: None,
        ssdeep: Some("3:abc:def".into()),
        mime: Some("application/x-dosexec".into()),
        verdict,
        sources: vec![],
        node: "local".into(),
        ..FileRecord::default()
    }
}
