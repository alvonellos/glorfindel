//! The API on the real engine: real files, a real ledger, real HTTP.
use std::{
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use futures_util::StreamExt;
use glorfindel_api::{
    Backend, BackendError, Event, ScanInfo, ScanRequest, ScanState, SearchQuery, Token, Verdict,
    client::Client, http,
};
use glorfindel_core::config::Config;
use glorfindel_server::{EngineBackend, MAX_ACTIVE};
use tokio::{net::TcpListener, time::timeout};

/// SHA-256 of the five bytes `hello`.
const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn quiet() -> Config {
    Config {
        discover: false,
        ..Config::default()
    }
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

async fn finished(engine: &EngineBackend, id: u64) -> ScanInfo {
    timeout(Duration::from_secs(30), async {
        loop {
            let scan = engine.get_scan(id).await.unwrap();
            if scan.state.is_finished() {
                return scan;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap()
}

fn folder_with(names: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in names {
        std::fs::write(dir.path().join(name), "hello").unwrap();
    }
    dir
}

#[tokio::test]
async fn scan_search_and_look_up_over_http() {
    let data = tempfile::tempdir().unwrap();
    let files = folder_with(&["one.txt", "two.txt", "three.txt"]);
    let engine = Arc::new(EngineBackend::open(data.path(), quiet()).unwrap());
    let token = Token::generate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Client::new(listener.local_addr().unwrap(), token.clone());
    tokio::spawn(http::serve(listener, engine.clone(), token));
    let mut events = client.events().await.unwrap();

    let scan = client
        .start_scan(&ScanRequest::new([text(files.path())]))
        .await
        .unwrap();
    let done = finished(&engine, scan.id).await;
    assert_eq!(done.state, ScanState::Completed);
    assert_eq!((done.files_seen, done.files_hashed), (3, 3));

    let completed = timeout(Duration::from_secs(5), async {
        while let Some(Ok(event)) = events.next().await {
            if matches!(event, Event::Scan { scan } if scan.state == ScanState::Completed) {
                return true;
            }
        }
        false
    });
    assert!(completed.await.unwrap());

    let mut query = SearchQuery::new(".txt");
    query.limit = Some(2);
    let first = client.search(&query).await.unwrap();
    assert_eq!(first.items.len(), 2);
    query.cursor = first.next_cursor;
    let second = client.search(&query).await.unwrap();
    assert_eq!((second.items.len(), second.next_cursor), (1, None));
    assert_eq!(second.items[0].sha256.as_deref(), Some(HELLO));

    let report = client.lookup_hash(HELLO).await.unwrap();
    assert_eq!(report.verdict, Verdict::SeenBefore);
    assert_eq!(report.files.len(), 3);
    let stranger = client.lookup_hash(&"0".repeat(64)).await.unwrap();
    assert_eq!(
        (stranger.verdict, stranger.files.len()),
        (Verdict::Unknown, 0)
    );

    let nodes = client.nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(report.files[0].node, nodes[0].id);
    assert!(report.files[0].sources.is_empty());
    let quotas = client.quotas().await.unwrap();
    assert_eq!(
        (quotas[0].used_today, quotas[0].daily_limit),
        (0, Some(500))
    );
    assert!(client.detections().await.is_err(), "not an empty all-clear");
    assert_eq!(client.list_scans().await.unwrap().len(), 1);
}

#[tokio::test]
async fn bad_paths_cursors_and_ids_are_refused() {
    let data = tempfile::tempdir().unwrap();
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    let missing = text(&data.path().join("nope"));
    for path in ["relative/path".to_string(), missing] {
        let r = engine.start_scan(ScanRequest::new([path])).await;
        assert!(matches!(r, Err(BackendError::Invalid(_))));
    }
    for cursor in ["x", "999999999999"] {
        let mut q = SearchQuery::new("a");
        q.cursor = Some(cursor.into());
        let r = engine.search(q).await;
        assert!(matches!(r, Err(BackendError::Invalid(_))), "{cursor}");
    }
    assert!(matches!(
        engine.get_scan(1).await,
        Err(BackendError::NotFound)
    ));
    assert!(matches!(
        engine.cancel_scan(1).await,
        Err(BackendError::NotFound)
    ));
}

#[tokio::test]
async fn cancelling_and_the_queue_limit() {
    let data = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    for i in 0..3000 {
        std::fs::write(files.path().join(format!("{i}")), "x").unwrap();
    }
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    let request = ScanRequest::new([text(files.path())]);
    let mut ids = Vec::new();
    // Nothing here yields to the runtime, but the scan thread runs on its own.
    for _ in 0..MAX_ACTIVE {
        ids.push(engine.start_scan(request.clone()).await.unwrap().id);
    }
    let last = *ids.last().unwrap();
    let cancelled = engine.cancel_scan(last).await.unwrap();
    assert_eq!(cancelled.state, ScanState::Cancelled);
    assert!(matches!(
        engine.cancel_scan(last).await,
        Err(BackendError::Conflict(_))
    ));
    for id in &ids {
        // Some may already be done; that is a conflict, which is fine here.
        let _ = engine.cancel_scan(*id).await;
    }
    for id in ids {
        assert!(finished(&engine, id).await.state.is_finished());
    }
}

#[tokio::test]
async fn the_data_folder_survives_a_restart() {
    let data = tempfile::tempdir().unwrap();
    let files = folder_with(&["kept.txt"]);
    {
        let engine = EngineBackend::open(data.path(), quiet()).unwrap();
        let scan = engine
            .start_scan(ScanRequest::new([text(files.path())]))
            .await
            .unwrap();
        finished(&engine, scan.id).await;
        assert!(
            EngineBackend::open(data.path(), quiet()).is_err(),
            "locked while in use"
        );
    }
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    let page = engine.search(SearchQuery::new("kept")).await.unwrap();
    assert_eq!(page.items.len(), 1);
}

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn the_server_binary_answers() {
    let data = tempfile::tempdir().unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_glorfindel-server"))
        .arg("--data-dir")
        .arg(data.path())
        .args(["--http", "127.0.0.1:0", "--socket", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Kill(child);
    let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
    let line = lines.next().unwrap().unwrap();
    let addr = line.strip_prefix("http ").unwrap().parse().unwrap();
    lines.next().unwrap().unwrap();
    lines.next().unwrap().unwrap();
    let token = Token::load(&data.path().join("api.token")).unwrap();
    assert_eq!(Client::new(addr, token).nodes().await.unwrap().len(), 1);
}

#[test]
fn the_server_binary_refuses_the_network() {
    let data = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_glorfindel-server"))
        .arg("--data-dir")
        .arg(data.path())
        .args(["--http", "0.0.0.0:0", "--socket", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("loopback"));
}
