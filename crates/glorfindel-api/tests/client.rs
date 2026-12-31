//! The typed client and the event WebSocket against a live server.
mod common;

use std::time::Duration;

use common::{file, server};
use futures_util::StreamExt;
use glorfindel_api::{
    ErrorCode, Event, ScanRequest, ScanState, SearchQuery, Token, Verdict,
    client::{Client, ClientError},
};

#[tokio::test]
async fn every_call() {
    let s = server().await;
    let c = Client::new(s.http, s.token.clone());
    let scan = c.start_scan(&ScanRequest::new(["/x"])).await.unwrap();
    s.backend
        .add_file(scan.id, file("/x/a b&c", Verdict::Suspicious))
        .unwrap();
    assert_eq!(c.list_scans().await.unwrap().len(), 1);
    assert_eq!(c.get_scan(scan.id).await.unwrap().flagged, Some(1));
    // Characters with meaning in URLs must survive the query string.
    let page = c.search(&SearchQuery::new("a b&c")).await.unwrap();
    assert_eq!(page.items.len(), 1);
    let report = c.lookup_hash(&"d".repeat(64)).await.unwrap();
    assert_eq!(report.verdict, Verdict::Suspicious);
    assert_eq!(c.nodes().await.unwrap().len(), 1);
    assert_eq!(c.detections().await.unwrap().len(), 1);
    assert!(c.quotas().await.unwrap().is_empty());
    assert_eq!(
        c.cancel_scan(scan.id).await.unwrap().state,
        ScanState::Cancelled
    );
}

#[tokio::test]
async fn errors_are_typed() {
    let s = server().await;
    let c = Client::new(s.http, s.token.clone());
    match c.get_scan(5).await {
        Err(ClientError::Api(e)) => assert_eq!(e.code, ErrorCode::NotFound),
        other => panic!("{other:?}"),
    }
    let stranger = Client::new(s.http, Token::generate().unwrap());
    match stranger.nodes().await {
        Err(ClientError::Api(e)) => assert_eq!(e.code, ErrorCode::Unauthorized),
        other => panic!("{other:?}"),
    }
    assert!(stranger.events().await.is_err());
}

#[tokio::test]
async fn path_tricks_are_stopped_before_sending() {
    let s = server().await;
    let c = Client::new(s.http, s.token.clone());
    for bad in ["../scans", "a?q=1", ""] {
        match c.lookup_hash(bad).await {
            Err(ClientError::Api(e)) => assert_eq!(e.code, ErrorCode::BadRequest),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn no_server_is_a_transport_error() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let c = Client::new(port, Token::generate().unwrap());
    assert!(matches!(
        c.list_scans().await,
        Err(ClientError::Transport(_))
    ));
    assert!(c.events().await.is_err());
}

#[tokio::test]
async fn events_arrive_live() {
    let s = server().await;
    let c = Client::new(s.http, s.token.clone());
    let mut events = c.events().await.unwrap();
    let scan = c.start_scan(&ScanRequest::new(["/x"])).await.unwrap();
    s.backend
        .add_file(scan.id, file("/x/evil", Verdict::KnownBad))
        .unwrap();
    s.backend.finish(scan.id).unwrap();

    let mut seen = Vec::new();
    while seen.len() < 4 {
        let next = tokio::time::timeout(Duration::from_secs(5), events.next()).await;
        seen.push(next.unwrap().unwrap().unwrap());
    }
    assert!(matches!(&seen[0], Event::Scan { scan } if scan.state == ScanState::Queued));
    assert!(matches!(&seen[1], Event::Detection { file, .. } if file.path == "/x/evil"));
    assert!(matches!(&seen[3], Event::Scan { scan } if scan.state == ScanState::Completed));
}

#[tokio::test]
async fn a_slow_listener_is_told_it_missed_events() {
    let s = server().await;
    let c = Client::new(s.http, s.token.clone());
    let mut events = c.events().await.unwrap();
    let scan = c.start_scan(&ScanRequest::new(["/x"])).await.unwrap();
    // No await between these, so the single-threaded runtime cannot drain.
    for i in 0..1000 {
        s.backend
            .add_file(scan.id, file(&format!("/x/{i}"), Verdict::Unknown))
            .unwrap();
    }
    let lagged = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(event)) = events.next().await {
            if matches!(event, Event::Lagged { missed } if missed > 0) {
                return true;
            }
        }
        false
    });
    assert!(lagged.await.unwrap());
}

#[tokio::test]
async fn pause_resume_checklist_and_quarantine_calls() {
    let s = server().await;
    let c = Client::new(s.http, s.token.clone());
    let scan = c.start_scan(&ScanRequest::new(["/x"])).await.unwrap();
    assert_eq!(
        c.pause_scan(scan.id).await.unwrap().state,
        ScanState::Paused
    );
    assert_eq!(
        c.resume_scan(scan.id).await.unwrap().state,
        ScanState::Queued
    );
    assert_eq!(c.tick_checklist("patch", true).await.unwrap(), ["patch"]);
    assert_eq!(c.checklist().await.unwrap(), ["patch"]);
    assert!(c.tick_checklist("../scans", true).await.is_err());
    let unavailable = |e: ClientError| match e {
        ClientError::Api(e) => assert_eq!(e.code, ErrorCode::Unavailable),
        other => panic!("{other:?}"),
    };
    unavailable(c.quarantine_items().await.unwrap_err());
    unavailable(c.tick_item(1, true).await.unwrap_err());
    let mut request = glorfindel_api::ApplyRequest {
        action: glorfindel_api::QuarantineAction::Quarantine,
        ids: vec![1],
        confirm: false,
    };
    match c.apply(&request).await {
        Err(ClientError::Api(e)) => assert_eq!(e.code, ErrorCode::BadRequest),
        other => panic!("{other:?}"),
    }
    request.confirm = true;
    unavailable(c.apply(&request).await.unwrap_err());
}
