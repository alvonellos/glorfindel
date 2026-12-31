//! What the engine has on record, as it reads over the socket and HTTP: the
//! outside opinions, request counts, unreadable files and scan events.
use std::{path::Path, sync::Arc, time::Duration};

use glorfindel_api::{
    Backend, Event, ScanInfo, ScanRequest, ScanState, SearchQuery, Token, Verdict, socket,
};
use glorfindel_core::{
    config::Config,
    ledger::Event as Fact,
    store::Store,
    verdict::{Opinion, State},
};
use glorfindel_server::{EngineBackend, VT_DAILY, VT_PER_MINUTE};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

/// SHA-256, SHA-1 and MD5 of the five bytes `hello`.
const SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const SHA1: &str = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d";
const MD5: &str = "5d41402abc4b2a76b9719d911017c592";

fn quiet() -> Config {
    Config {
        discover: false,
        ..Config::default()
    }
}

fn opinion(source: &str, state: State) -> Fact {
    Fact::Verdict(Opinion {
        sha256: SHA256.into(),
        source: source.into(),
        state,
        detail: format!("{source} says so"),
        license: "test".into(),
        checked: 1,
    })
}

async fn scan(engine: &EngineBackend, folder: &Path) -> ScanInfo {
    let folder = folder.to_string_lossy().into_owned();
    let id = engine
        .start_scan(ScanRequest::new([folder]))
        .await
        .unwrap()
        .id;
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

#[tokio::test]
async fn opinions_reach_search_and_lookup_under_every_hash() {
    let data = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("sample.bin"), "hello").unwrap();
    {
        let mut store = Store::open(data.path()).unwrap();
        store
            .record(vec![
                opinion("circl", State::Known),
                opinion("virustotal", State::Malicious),
            ])
            .unwrap();
    }
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();

    // A source may know a hash before any file here has it.
    let early = engine.lookup_hash(SHA256.into()).await.unwrap();
    assert_eq!((early.verdict, early.files.len()), (Verdict::KnownBad, 0));

    assert_eq!(
        scan(&engine, files.path()).await.state,
        ScanState::Completed
    );
    for hash in [SHA256, SHA1, MD5] {
        let report = engine.lookup_hash(hash.into()).await.unwrap();
        assert_eq!(report.verdict, Verdict::KnownBad, "{hash}");
        assert_eq!(report.files.len(), 1, "{hash}");
    }
    let page = engine.search(SearchQuery::new("sample")).await.unwrap();
    let file = &page.items[0];
    assert_eq!(file.verdict, Verdict::KnownBad);
    assert_eq!(file.sha1.as_deref(), Some(SHA1));
    assert_eq!(file.md5.as_deref(), Some(MD5));
    assert!(file.mime.is_some());
    let sources: Vec<_> = file
        .sources
        .iter()
        .map(|s| (s.source.as_str(), s.verdict, s.detail.as_str()))
        .collect();
    assert_eq!(
        sources,
        [
            ("circl", Verdict::KnownSoftware, "circl says so"),
            ("virustotal", Verdict::KnownBad, "virustotal says so"),
        ]
    );
}

#[tokio::test]
async fn quotas_count_recorded_requests() {
    let data = tempfile::tempdir().unwrap();
    {
        let mut store = Store::open(data.path()).unwrap();
        let ask = |source: &str| Fact::Request {
            source: source.into(),
            subject: SHA256.into(),
        };
        store
            .record(vec![ask("virustotal"), ask("virustotal"), ask("circl")])
            .unwrap();
    }
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    let quotas = engine.quotas().await.unwrap();
    assert_eq!(quotas.len(), 1);
    let q = &quotas[0];
    assert_eq!(q.source, "virustotal");
    assert_eq!(q.daily_limit, Some(VT_DAILY));
    assert_eq!(q.per_minute_limit, Some(VT_PER_MINUTE));
    // Both were just recorded. A run across midnight UTC may see fewer today.
    assert_eq!(q.used_last_minute, 2);
    assert!(q.used_today <= 2);
}

#[cfg(unix)]
#[tokio::test]
async fn an_unreadable_file_is_listed_without_hashes() {
    use std::os::unix::fs::PermissionsExt;
    let data = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let locked = files.path().join("locked.bin");
    std::fs::write(&locked, "hello").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    // The administrator can read anything, so there is nothing to test then.
    if std::fs::read(&locked).is_ok() {
        return;
    }
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    assert_eq!(
        scan(&engine, files.path()).await.state,
        ScanState::Completed
    );
    let page = engine.search(SearchQuery::new("locked")).await.unwrap();
    assert_eq!(page.items[0].sha256, None);
    assert_eq!(page.items[0].verdict, Verdict::Unknown);
}

#[tokio::test]
async fn events_follow_a_scan_from_queued_to_completed() {
    let data = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("a"), "hello").unwrap();
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    let mut events = engine.subscribe();
    scan(&engine, files.path()).await;
    let mut states = Vec::new();
    while let Ok(Event::Scan { scan }) = events.try_recv() {
        states.push(scan.state);
    }
    assert_eq!(states.first(), Some(&ScanState::Queued));
    assert_eq!(states.get(1), Some(&ScanState::Running));
    assert_eq!(states.last(), Some(&ScanState::Completed));
}

#[tokio::test]
async fn dropping_the_engine_during_a_scan_releases_the_folder() {
    let data = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    for i in 0..2000 {
        std::fs::write(files.path().join(format!("{i}")), "x").unwrap();
    }
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    let folder = files.path().to_string_lossy().into_owned();
    engine.start_scan(ScanRequest::new([folder])).await.unwrap();
    drop(engine);
    assert!(EngineBackend::open(data.path(), quiet()).is_ok());
}

#[tokio::test]
async fn the_socket_api_drives_the_real_engine() {
    let data = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("a"), "hello").unwrap();
    let engine = Arc::new(EngineBackend::open(data.path(), quiet()).unwrap());
    let token = Token::generate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(socket::serve(listener, engine.clone(), token.clone()));

    let (read, mut write) = TcpStream::connect(address).await.unwrap().into_split();
    let mut lines = BufReader::new(read).lines();
    let folder = serde_json::to_string(&files.path().to_string_lossy()).unwrap();
    let requests = [
        format!(
            r#"{{"id":1,"op":"auth","params":{{"token":"{}"}}}}"#,
            token.expose()
        ),
        format!(r#"{{"id":2,"op":"start_scan","params":{{"paths":[{folder}]}}}}"#),
        r#"{"id":3,"op":"detections"}"#.to_string(),
        r#"{"id":4,"op":"nodes"}"#.to_string(),
    ];
    let mut replies = Vec::new();
    for request in requests {
        write
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let line = timeout(Duration::from_secs(10), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        replies.push(line);
    }
    assert!(replies[0].contains(r#""api_version":1"#));
    assert!(replies[1].contains(r#""state":"queued""#));
    assert!(replies[2].contains(r#""result":[]"#));
    assert!(replies[3].contains(r#""role":"leader""#));
}

#[tokio::test]
async fn detected_files_move_only_after_a_confirmed_request() {
    use glorfindel_api::{ApplyRequest, QuarantineAction};
    let data = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let sample = files.path().join("sample.bin");
    std::fs::write(&sample, "hello").unwrap();
    {
        let mut store = Store::open(data.path()).unwrap();
        store
            .record(vec![Fact::Verdict(Opinion {
                sha256: SHA256.into(),
                source: "virustotal".into(),
                state: State::Malicious,
                detail: "40 of 70 engines Test.Harmless".into(),
                license: "test".into(),
                checked: 1,
            })])
            .unwrap();
    }
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    assert!(engine.quarantine_items().await.unwrap().is_empty());
    let mut events = engine.subscribe();
    let done = scan(&engine, files.path()).await;
    assert_eq!(
        done.flagged,
        Some(1),
        "known malware is never reported as 0"
    );
    let mut announced = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let Event::Detection { file, .. } = event {
            announced.push(file.sha256);
        }
    }
    assert_eq!(announced, [Some(SHA256.to_string())]);

    let bad = &engine.detections(10).await.unwrap()[0];
    assert_eq!((bad.hits, bad.seen), (40, 1));
    assert_eq!(bad.virus_names, ["Test.Harmless"]);
    assert!(bad.modified.is_some() && bad.last_seen.is_some());

    let item = engine.quarantine_items().await.unwrap().remove(0);
    assert_eq!((item.state.as_str(), item.selected), ("flagged", true));
    assert!(sample.exists(), "a tick alone moves nothing");

    let request = |action, confirm| ApplyRequest {
        action,
        ids: vec![item.id],
        confirm,
    };
    let refused = engine
        .apply(request(QuarantineAction::Quarantine, false))
        .await;
    assert!(refused.is_err() && sample.exists());

    // Unticked items stay where they are, even when confirmed.
    assert!(!engine.tick_item(item.id, false).await.unwrap().selected);
    let done = engine
        .apply(request(QuarantineAction::Quarantine, true))
        .await
        .unwrap();
    assert!(done[0].error.is_some() && sample.exists());

    engine.tick_item(item.id, true).await.unwrap();
    let done = engine
        .apply(request(QuarantineAction::Quarantine, true))
        .await
        .unwrap();
    assert_eq!(done[0].error, None);
    assert!(!sample.exists());

    let done = engine
        .apply(request(QuarantineAction::Restore, true))
        .await
        .unwrap();
    assert_eq!(done[0].error, None);
    assert_eq!(std::fs::read(&sample).unwrap(), b"hello");
    assert!(engine.tick_item(9999, true).await.is_err());
}

#[tokio::test]
async fn checklist_ticks_survive_a_restart() {
    let data = tempfile::tempdir().unwrap();
    {
        let engine = EngineBackend::open(data.path(), quiet()).unwrap();
        engine.tick_checklist("patch".into(), true).await.unwrap();
        engine.tick_checklist("scan".into(), true).await.unwrap();
        engine.tick_checklist("scan".into(), false).await.unwrap();
    }
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    assert_eq!(engine.checklist().await.unwrap(), ["patch"]);
}

#[tokio::test]
async fn a_paused_scan_waits_and_then_finishes_every_file() {
    let data = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    for i in 0..1500 {
        std::fs::write(files.path().join(format!("{i}")), "x").unwrap();
    }
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    let folder = files.path().to_string_lossy().into_owned();
    let id = engine
        .start_scan(ScanRequest::new([folder]))
        .await
        .unwrap()
        .id;
    engine.pause_scan(id).await.unwrap();
    assert!(engine.pause_scan(id).await.is_err());
    let state = |id| {
        let engine = &engine;
        async move { engine.get_scan(id).await.unwrap().state }
    };
    for _ in 0..500 {
        if state(id).await == ScanState::Paused {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(state(id).await, ScanState::Paused);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(state(id).await, ScanState::Paused, "it stays paused");

    engine.resume_scan(id).await.unwrap();
    for _ in 0..3000 {
        if state(id).await.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let done = engine.get_scan(id).await.unwrap();
    assert_eq!(done.state, ScanState::Completed);
    assert_eq!(done.files_hashed, 1500);
    assert!(engine.resume_scan(id).await.is_err());
}

/// A path as `glorfindel-quarantine` stores it on this system.
fn raw(path: &std::path::Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec()
    }
    #[cfg(windows)]
    {
        std::os::windows::ffi::OsStrExt::encode_wide(path.as_os_str())
            .flat_map(u16::to_le_bytes)
            .collect()
    }
}

#[tokio::test]
async fn an_interrupted_move_is_repaired_only_when_confirmed() {
    use glorfindel_api::{ApplyRequest, QuarantineAction};
    use glorfindel_quarantine::{Finding, Verdict};
    let data = tempfile::tempdir().unwrap();
    // The vault is stored under its real path, which on Mac and Windows differs
    // from the temporary folder's usual name.
    let vault = data.path().canonicalize().unwrap().join("vault");
    let files = tempfile::tempdir().unwrap();
    let sample = files.path().canonicalize().unwrap().join("sample.bin");
    std::fs::write(&sample, "hello").unwrap();
    // A crash after the move was recorded but before anything moved.
    let id = {
        let rows =
            glorfindel_quarantine::Store::open(&data.path().join("remediation.sqlite")).unwrap();
        let finding = Finding::new(&sample, SHA256, Verdict::Bad, "test", "planted");
        let id = rows.flag(&finding).unwrap().unwrap();
        let sql = rusqlite::Connection::open(data.path().join("remediation.sqlite")).unwrap();
        let staged = sample.with_file_name(format!(".sample.bin.glorfindel-{id}"));
        let sealed = vault.join(format!("{id}-{SHA256}.quarantine"));
        // The same bytes the store itself keeps for a path.
        sql.execute(
            "UPDATE remediation SET state = 'in_progress', staged_raw = ?1, vault_raw = ?2",
            [raw(&staged), raw(&sealed)],
        )
        .unwrap();
        id
    };
    let engine = EngineBackend::open(data.path(), quiet()).unwrap();
    let state = async || engine.quarantine_items().await.unwrap()[0].state.clone();
    assert_eq!(state().await, "in_progress", "opening repairs nothing");

    let request = |ids, confirm| ApplyRequest {
        action: QuarantineAction::Recover,
        ids,
        confirm,
    };
    assert!(engine.apply(request(vec![id], false)).await.is_err());
    assert!(engine.apply(request(vec![id + 1], true)).await.is_err());
    assert_eq!(state().await, "in_progress");

    let done = engine.apply(request(vec![id], true)).await.unwrap();
    assert_eq!((done[0].id, &done[0].error), (id, &None));
    assert!(sample.exists());

    // A file that changed or went away is no longer offered as waiting.
    assert_eq!(state().await, "flagged");
    std::fs::write(&sample, "something else").unwrap();
    assert_eq!(state().await, "changed");
    std::fs::remove_file(&sample).unwrap();
    assert_eq!(state().await, "gone");
}
