//! The JSON-lines socket against a live server.
mod common;

use std::time::Duration;

use common::{Server, file, server};
use glorfindel_api::{
    Verdict,
    socket::{MAX_CONNECTIONS, MAX_LINE, MAX_PENDING},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    time::timeout,
};

struct Conn {
    read: BufReader<OwnedReadHalf>,
    write: OwnedWriteHalf,
}

impl Conn {
    async fn open(s: &Server) -> Self {
        let (read, write) = TcpStream::connect(s.socket).await.unwrap().into_split();
        Self {
            read: BufReader::new(read),
            write,
        }
    }

    async fn authed(s: &Server) -> Self {
        let mut c = Self::open(s).await;
        let auth = json!({"id": 0, "op": "auth", "params": {"token": s.token.expose()}});
        assert_eq!(c.ask(auth).await["ok"], true);
        c
    }

    async fn send(&mut self, line: &str) {
        self.write.write_all(line.as_bytes()).await.unwrap();
        self.write.write_all(b"\n").await.unwrap();
    }

    /// `None` once the server has closed the connection.
    async fn recv(&mut self) -> Option<Value> {
        let mut line = String::new();
        let n = timeout(Duration::from_secs(10), self.read.read_line(&mut line))
            .await
            .unwrap();
        match n {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(serde_json::from_str(&line).unwrap()),
        }
    }

    async fn ask(&mut self, request: Value) -> Value {
        self.send(&request.to_string()).await;
        self.recv().await.unwrap()
    }
}

#[tokio::test]
async fn every_operation() {
    let s = server().await;
    let mut c = Conn::authed(&s).await;
    let r = c
        .ask(json!({"id": 1, "op": "start_scan", "params": {"paths": ["/x"]}}))
        .await;
    assert_eq!((&r["id"], &r["result"]["id"]), (&json!(1), &json!(1)));
    s.backend
        .add_file(1, file("/x/a", Verdict::KnownSoftware))
        .unwrap();
    let r = c.ask(json!({"id": 2, "op": "list_scans"})).await;
    assert_eq!(r["result"].as_array().unwrap().len(), 1);
    let r = c
        .ask(json!({"id": 3, "op": "get_scan", "params": {"id": 1}}))
        .await;
    assert_eq!(r["result"]["files_hashed"], 1);
    let r = c
        .ask(json!({"id": 4, "op": "search", "params": {"q": "/x/"}}))
        .await;
    assert_eq!(r["result"]["items"][0]["path"], "/x/a");
    let hash = "d".repeat(64);
    let r = c
        .ask(json!({"id": 5, "op": "lookup_hash", "params": {"hash": hash}}))
        .await;
    assert_eq!(r["result"]["verdict"], "known_software");
    let r = c.ask(json!({"id": 6, "op": "nodes"})).await;
    assert_eq!(r["result"][0]["id"], "local");
    let r = c.ask(json!({"id": 8, "op": "detections"})).await;
    assert_eq!(r["result"], json!([]));
    let r = c.ask(json!({"id": 9, "op": "quotas"})).await;
    assert_eq!(r["result"], json!([]));
    let r = c
        .ask(json!({"id": 7, "op": "cancel_scan", "params": {"id": 1}}))
        .await;
    assert_eq!(r["result"]["state"], "cancelled");
}

#[tokio::test]
async fn errors_keep_the_connection_open() {
    let s = server().await;
    let mut c = Conn::authed(&s).await;
    for (request, code) in [
        (json!({"id": 1, "op": "explode"}), "bad_request"),
        (
            json!({"id": 1, "op": "get_scan", "params": {"id": 9}}),
            "not_found",
        ),
        (
            json!({"id": 1, "op": "start_scan", "params": {"paths": []}}),
            "bad_request",
        ),
        (
            json!({"id": 1, "op": "lookup_hash", "params": {"hash": "x"}}),
            "bad_request",
        ),
        (
            json!({"id": 1, "op": "auth", "params": {"token": "x"}}),
            "bad_request",
        ),
    ] {
        let r = c.ask(request).await;
        assert_eq!(
            (&r["ok"], &r["error"]["code"]),
            (&json!(false), &json!(code))
        );
    }
    c.send("{{{").await;
    assert_eq!(c.recv().await.unwrap()["error"]["code"], "bad_request");
    assert_eq!(c.ask(json!({"id": 2, "op": "nodes"})).await["ok"], true);
}

#[tokio::test]
async fn nothing_works_before_auth() {
    let s = server().await;
    for first in [
        json!({"id": 1, "op": "start_scan", "params": {"paths": ["/x"]}}).to_string(),
        json!({"id": 1, "op": "auth", "params": {"token": "0".repeat(64)}}).to_string(),
        "GET / HTTP/1.1".to_string(),
    ] {
        let mut c = Conn::open(&s).await;
        c.send(&first).await;
        assert_eq!(c.recv().await.unwrap()["error"]["code"], "unauthorized");
        assert!(c.recv().await.is_none(), "connection must close");
    }
    let mut c = Conn::authed(&s).await;
    let r = c.ask(json!({"id": 1, "op": "list_scans"})).await;
    assert_eq!(
        r["result"],
        json!([]),
        "unauthenticated calls changed nothing"
    );
}

#[tokio::test(start_paused = true)]
async fn silent_clients_are_dropped() {
    let s = server().await;
    let mut c = Conn::open(&s).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let mut line = String::new();
    assert_eq!(c.read.read_line(&mut line).await.unwrap(), 0);
}

#[tokio::test]
async fn subscribe_acks_then_streams() {
    let s = server().await;
    let mut c = Conn::authed(&s).await;
    let r = c.ask(json!({"id": 1, "op": "subscribe"})).await;
    assert_eq!((&r["id"], &r["ok"]), (&json!(1), &json!(true)));
    s.backend.set_node(glorfindel_api::NodeStatus {
        id: "pc2".into(),
        name: "laptop".into(),
        role: glorfindel_api::NodeRole::Follower,
        online: false,
        uptime_secs: 1,
    });
    let event = c.recv().await.unwrap();
    assert_eq!(
        (&event["event"]["type"], &event["event"]["node"]["id"]),
        (&json!("node"), &json!("pc2"))
    );
    let r = c.ask(json!({"id": 2, "op": "subscribe"})).await;
    assert_eq!(r["error"]["code"], "conflict");
}

#[tokio::test]
async fn oversized_line_is_refused() {
    let s = server().await;
    let mut c = Conn::authed(&s).await;
    // Exactly one byte over, so no unread input is left to reset the socket.
    c.write.write_all(&vec![b'x'; MAX_LINE + 1]).await.unwrap();
    assert_eq!(
        c.recv().await.unwrap()["error"]["code"],
        "payload_too_large"
    );
    assert!(c.recv().await.is_none());
}

#[tokio::test]
async fn authenticated_connections_are_capped_and_slots_are_returned() {
    let s = server().await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        held.push(Conn::authed(&s).await);
    }
    let auth = json!({"id": 0, "op": "auth", "params": {"token": s.token.expose()}});
    let mut extra = Conn::open(&s).await;
    assert_eq!(
        extra.ask(auth.clone()).await["error"]["code"],
        "unavailable"
    );
    assert!(extra.recv().await.is_none());
    drop(held.pop());
    // The server notices the closed connection shortly afterwards.
    for attempt in 0..100 {
        let mut next = Conn::open(&s).await;
        if next.ask(auth.clone()).await["ok"] == true {
            return;
        }
        assert!(attempt < 99, "the slot never came back");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn idle_strangers_cannot_lock_out_a_real_caller() {
    let s = server().await;
    let mut idle = Vec::new();
    for _ in 0..MAX_PENDING * 2 {
        idle.push(Conn::open(&s).await);
    }
    let started = std::time::Instant::now();
    Conn::authed(&s).await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "did not wait for the auth timeout"
    );
    assert!(
        idle[0].recv().await.is_none(),
        "the oldest stranger was dropped"
    );
}
