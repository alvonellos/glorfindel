//! REST endpoints and the event WebSocket.
//!
//! | Method | Path | Answer |
//! |---|---|---|
//! | GET | `/v1/health` | `{"status":"ok","api_version":1}` (no token) |
//! | POST | `/v1/scans` | 201 [`ScanInfo`](crate::ScanInfo) |
//! | GET | `/v1/scans` | `[ScanInfo]` |
//! | GET | `/v1/scans/{id}` | `ScanInfo` |
//! | POST | `/v1/scans/{id}/cancel` | `ScanInfo` |
//! | POST | `/v1/scans/{id}/pause`, `/resume` | `ScanInfo` |
//! | GET | `/v1/quarantine` | `[QuarantineItem]` |
//! | PUT | `/v1/quarantine/{id}/selected` `{"on":true}` | `QuarantineItem` |
//! | POST | `/v1/quarantine/apply` `{"action","ids","confirm":true}` | `[ApplyResult]` |
//! | GET, PUT | `/v1/checklist`, `/v1/checklist/{id}` `{"on":true}` | ticked ids |
//! | GET | `/v1/search?q=&limit=&cursor=` | [`SearchPage`](crate::SearchPage) |
//! | GET | `/v1/hashes/{hex}` | [`HashReport`](crate::HashReport) |
//! | GET | `/v1/nodes` | `[NodeStatus]` |
//! | GET | `/v1/detections` | `[FileRecord]`, at most 500 |
//! | GET | `/v1/quotas` | `[Quota]` |
//! | GET | `/v1/events` | WebSocket of [`Event`](crate::Event) JSON |
//!
//! Every request needs a loopback `Host` and no `Origin` header; all but
//! health need `Authorization: Bearer <token>`.
// 2026-12-31 Claude: browsers always send Origin on cross-site POSTs and
// WebSockets, and the Host check stops DNS rebinding.
use std::{io, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, Path, Query, Request, State,
        rejection::{BytesRejection, PathRejection, QueryRejection},
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, broadcast::error::RecvError},
};

use crate::{
    ApiError, Backend, ErrorCode, Event, NodeStatus, ScanInfo, ScanRequest, SearchQuery, Token,
    error::ErrorBody, ops,
};

/// Largest request body accepted, in bytes. Enough for a full scan request.
pub const MAX_BODY: usize = 512 * 1024;

/// HTTP connections served at once. Upgraded WebSockets are not counted; they
/// need the token.
pub const MAX_CONNECTIONS: usize = 64;
/// Time allowed to send a request head, also between keep-alive requests.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct App {
    backend: Arc<dyn Backend>,
    token: Token,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.code.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(ErrorBody { error: self })).into_response()
    }
}

type Reply<T> = Result<Json<T>, ApiError>;

/// True if a `Host` header names this computer's loopback interface.
pub fn is_loopback_host(host: &str) -> bool {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => name,
        _ => host,
    };
    name == "127.0.0.1" || name == "[::1]" || name.eq_ignore_ascii_case("localhost")
}

fn check_origin(headers: &HeaderMap) -> Result<(), ApiError> {
    let host_ok = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .is_some_and(is_loopback_host);
    if !host_ok || headers.contains_key(header::ORIGIN) {
        return Err(ApiError::new(ErrorCode::Forbidden, "request refused"));
    }
    Ok(())
}

async fn local_only(request: Request, next: Next) -> Response {
    match check_origin(request.headers()) {
        Ok(()) => next.run(request).await,
        Err(e) => e.into_response(),
    }
}

async fn require_token(State(app): State<App>, request: Request, next: Next) -> Response {
    let ok = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|t| app.token.matches(t));
    if ok {
        next.run(request).await
    } else {
        ApiError::new(ErrorCode::Unauthorized, "missing or wrong token").into_response()
    }
}

/// The routes, for embedding or testing. Prefer [`serve`], which also checks
/// that the listener is loopback.
pub fn router(backend: Arc<dyn Backend>, token: Token) -> Router {
    let app = App { backend, token };
    let guarded = Router::new()
        .route("/v1/scans", post(start_scan).get(list_scans))
        .route("/v1/scans/{id}", get(get_scan))
        .route("/v1/scans/{id}/cancel", post(cancel_scan))
        .route("/v1/scans/{id}/pause", post(pause_scan))
        .route("/v1/scans/{id}/resume", post(resume_scan))
        .route("/v1/quarantine", get(quarantine_items))
        .route("/v1/quarantine/{id}/selected", put(tick_item))
        .route("/v1/quarantine/apply", post(apply))
        .route("/v1/checklist", get(checklist))
        .route("/v1/checklist/{id}", put(tick_checklist))
        .route("/v1/search", get(search))
        .route("/v1/hashes/{hash}", get(lookup))
        .route("/v1/nodes", get(nodes))
        .route("/v1/detections", get(detections))
        .route("/v1/quotas", get(quotas))
        .route("/v1/events", get(events))
        .route_layer(middleware::from_fn_with_state(app.clone(), require_token));
    Router::new()
        .route("/v1/health", get(health))
        .merge(guarded)
        .fallback(|| async { ApiError::new(ErrorCode::NotFound, "no such route") })
        .method_not_allowed_fallback(|| async {
            ApiError::new(ErrorCode::MethodNotAllowed, "method not allowed")
        })
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn(local_only))
        .with_state(app)
}

/// Serve until the task is dropped. Fails if `listener` is not on loopback.
pub async fn serve(
    listener: TcpListener,
    backend: Arc<dyn Backend>,
    token: Token,
) -> io::Result<()> {
    ensure_loopback(&listener)?;
    let app = router(backend, token);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = slots.clone().acquire_owned().await else {
            return Ok(());
        };
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                eprintln!("glorfindel-api: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let service = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            // A peer that sends no complete request head in time is dropped,
            // which frees its slot.
            let served = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
            // A broken connection is the peer's business.
            drop((served, permit));
        });
    }
}

pub(crate) fn ensure_loopback(listener: &TcpListener) -> io::Result<()> {
    if listener.local_addr()?.ip().is_loopback() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the glorfindel API only listens on loopback",
        ))
    }
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok", "api_version": crate::API_VERSION }))
}

async fn start_scan(
    State(app): State<App>,
    body: Result<Bytes, BytesRejection>,
) -> Result<(StatusCode, Json<ScanInfo>), ApiError> {
    let body = body.map_err(|e| {
        let code = if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ErrorCode::PayloadTooLarge
        } else {
            ErrorCode::BadRequest
        };
        ApiError::new(code, "could not read the body")
    })?;
    let request: ScanRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request(format!("bad JSON: {e}")))?;
    let scan = ops::start_scan(&*app.backend, request).await?;
    Ok((StatusCode::CREATED, Json(scan)))
}

async fn list_scans(State(app): State<App>) -> Reply<Vec<ScanInfo>> {
    Ok(Json(app.backend.list_scans().await?))
}

fn scan_id(id: Result<Path<u64>, PathRejection>) -> Result<u64, ApiError> {
    id.map(|Path(id)| id)
        .map_err(|_| ApiError::bad_request("scan id must be a number"))
}

async fn get_scan(State(app): State<App>, id: Result<Path<u64>, PathRejection>) -> Reply<ScanInfo> {
    Ok(Json(app.backend.get_scan(scan_id(id)?).await?))
}

async fn cancel_scan(
    State(app): State<App>,
    id: Result<Path<u64>, PathRejection>,
) -> Reply<ScanInfo> {
    Ok(Json(app.backend.cancel_scan(scan_id(id)?).await?))
}

async fn pause_scan(
    State(app): State<App>,
    id: Result<Path<u64>, PathRejection>,
) -> Reply<ScanInfo> {
    Ok(Json(app.backend.pause_scan(scan_id(id)?).await?))
}

async fn resume_scan(
    State(app): State<App>,
    id: Result<Path<u64>, PathRejection>,
) -> Reply<ScanInfo> {
    Ok(Json(app.backend.resume_scan(scan_id(id)?).await?))
}

fn json_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|e| ApiError::bad_request(format!("bad JSON: {e}")))
}

async fn quarantine_items(State(app): State<App>) -> Reply<Vec<crate::QuarantineItem>> {
    Ok(Json(app.backend.quarantine_items().await?))
}

async fn tick_item(
    State(app): State<App>,
    id: Result<Path<i64>, PathRejection>,
    body: Bytes,
) -> Reply<crate::QuarantineItem> {
    let Path(id) = id.map_err(|_| ApiError::bad_request("item id must be a number"))?;
    let tick: crate::Tick = json_body(&body)?;
    Ok(Json(app.backend.tick_item(id, tick.on).await?))
}

async fn apply(State(app): State<App>, body: Bytes) -> Reply<Vec<crate::ApplyResult>> {
    Ok(Json(ops::apply(&*app.backend, json_body(&body)?).await?))
}

async fn checklist(State(app): State<App>) -> Reply<Vec<String>> {
    Ok(Json(app.backend.checklist().await?))
}

async fn tick_checklist(
    State(app): State<App>,
    Path(id): Path<String>,
    body: Bytes,
) -> Reply<Vec<String>> {
    let tick: crate::Tick = json_body(&body)?;
    Ok(Json(ops::tick_checklist(&*app.backend, id, tick.on).await?))
}

async fn search(
    State(app): State<App>,
    query: Result<Query<SearchQuery>, QueryRejection>,
) -> Reply<crate::SearchPage> {
    let Query(query) = query.map_err(|e| ApiError::bad_request(e.body_text()))?;
    Ok(Json(ops::search(&*app.backend, query).await?))
}

async fn lookup(State(app): State<App>, Path(hash): Path<String>) -> Reply<crate::HashReport> {
    Ok(Json(ops::lookup_hash(&*app.backend, &hash).await?))
}

async fn nodes(State(app): State<App>) -> Reply<Vec<NodeStatus>> {
    Ok(Json(app.backend.nodes().await?))
}

async fn detections(State(app): State<App>) -> Reply<Vec<crate::FileRecord>> {
    Ok(Json(
        app.backend
            .detections(crate::SearchQuery::MAX_LIMIT)
            .await?,
    ))
}

async fn quotas(State(app): State<App>) -> Reply<Vec<crate::Quota>> {
    Ok(Json(app.backend.quotas().await?))
}

async fn events(State(app): State<App>, upgrade: WebSocketUpgrade) -> Response {
    // Subscribe before answering so nothing is missed after the handshake.
    let receiver = app.backend.subscribe();
    upgrade
        .max_message_size(4096)
        .on_upgrade(move |socket| stream_events(socket, receiver))
}

async fn stream_events(mut socket: WebSocket, mut rx: tokio::sync::broadcast::Receiver<Event>) {
    loop {
        tokio::select! {
            event = rx.recv() => {
                let event = match event {
                    Ok(e) => e,
                    Err(RecvError::Lagged(missed)) => Event::Lagged { missed },
                    Err(RecvError::Closed) => break,
                };
                let Ok(text) = serde_json::to_string(&event) else { break };
                if socket.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                if !matches!(incoming, Some(Ok(m)) if !matches!(m, Message::Close(_))) {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_hosts() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:8080",
            "localhost",
            "LocalHost:1",
            "[::1]",
            "[::1]:9",
        ] {
            assert!(is_loopback_host(ok), "{ok}");
        }
        for bad in [
            "",
            "evil.example",
            "127.0.0.1.evil.example",
            "localhost.evil.example:80",
            "192.168.1.2:80",
            "[::2]:1",
            "localhost:abc",
        ] {
            assert!(!is_loopback_host(bad), "{bad}");
        }
    }

    #[test]
    fn origin_and_host_rules() {
        let mut h = HeaderMap::new();
        assert!(check_origin(&h).is_err(), "no Host");
        h.insert(header::HOST, "localhost".parse().unwrap());
        assert!(check_origin(&h).is_ok());
        h.insert(header::ORIGIN, "null".parse().unwrap());
        assert_eq!(check_origin(&h).unwrap_err().code, ErrorCode::Forbidden);
    }

    #[tokio::test]
    async fn refuses_non_loopback_listeners() {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let e = ensure_loopback(&listener).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }
}
