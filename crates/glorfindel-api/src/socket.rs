//! The same operations as one JSON object per line over loopback TCP, for
//! scripts and tools that do not want HTTP.
//!
//! The first line must authenticate:
//! ```text
//! -> {"id":1,"op":"auth","params":{"token":"…"}}
//! <- {"id":1,"ok":true,"result":{"api_version":1}}
//! -> {"id":2,"op":"lookup_hash","params":{"hash":"…"}}
//! <- {"id":2,"ok":true,"result":{…}}
//! -> {"id":3,"op":"subscribe"}
//! <- {"id":3,"ok":true,"result":null}
//! <- {"event":{"type":"scan",…}}
//! ```
//! Operations: `auth`, `start_scan`, `list_scans`, `get_scan`, `cancel_scan`,
//! `search`, `lookup_hash`, `nodes`, `detections`, `quotas`, `pause_scan`,
//! `resume_scan`, `quarantine_items`, `tick_item`, `apply`, `checklist`,
//! `tick_checklist`, `subscribe`.
// 2026-12-31 Claude: one writer task per connection keeps lines whole when
// replies and events arrive together.
use std::{collections::VecDeque, io, sync::Arc, time::Duration};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, broadcast::error::RecvError, mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

use crate::{
    ApiError, ApplyRequest, Backend, ErrorCode, Event, ScanRequest, SearchQuery, Token, ops,
};

/// Longest accepted line, in bytes.
pub const MAX_LINE: usize = 512 * 1024;
/// Authenticated connections served at once; more are told to try later.
pub const MAX_CONNECTIONS: usize = 32;
/// Unauthenticated connections held at once.
pub const MAX_PENDING: usize = 32;
/// Time allowed to send the `auth` line.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// A reader that takes longer than this to accept a line is disconnected.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// One operation and its parameters.
#[derive(Deserialize)]
#[serde(tag = "op", content = "params", rename_all = "snake_case")]
enum Op {
    Auth { token: String },
    StartScan(ScanRequest),
    ListScans,
    GetScan { id: u64 },
    CancelScan { id: u64 },
    Search(SearchQuery),
    LookupHash { hash: String },
    Nodes,
    Detections,
    Quotas,
    PauseScan { id: u64 },
    ResumeScan { id: u64 },
    QuarantineItems,
    TickItem { id: i64, on: bool },
    Apply(ApplyRequest),
    Checklist,
    TickChecklist { id: String, on: bool },
    Subscribe,
}

/// Serve until the task is dropped. Fails if `listener` is not on loopback.
pub async fn serve(
    listener: TcpListener,
    backend: Arc<dyn Backend>,
    token: Token,
) -> io::Result<()> {
    crate::http::ensure_loopback(&listener)?;
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // Connections that have not authenticated yet, oldest first. When full the
    // oldest is dropped, so idle strangers cannot lock real callers out.
    let mut pending: VecDeque<oneshot::Sender<()>> = VecDeque::new();
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                // Running out of file handles must not stop the server.
                eprintln!("glorfindel-api: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        pending.retain(|p| !p.is_closed());
        if pending.len() >= MAX_PENDING {
            pending.pop_front();
        }
        let (keep, evicted) = oneshot::channel();
        pending.push_back(keep);
        let (backend, token, slots) = (backend.clone(), token.clone(), slots.clone());
        tokio::spawn(async move {
            // A dropped connection is normal; nothing to report.
            let _ = connection(stream, backend, token, slots, evicted).await;
        });
    }
}

/// `Ok(None)` at end of stream; `InvalidData` if the line is too long.
async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    (&mut *reader)
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if line.is_empty() {
        return Ok(None);
    }
    if line.len() > MAX_LINE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
    }
    Ok(Some(line))
}

fn parse(line: &[u8]) -> (Value, Result<Op, ApiError>) {
    let mut value: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(_) => return (Value::Null, Err(ApiError::bad_request("not JSON"))),
    };
    let id = value
        .as_object_mut()
        .and_then(|o| o.remove("id"))
        .unwrap_or(Value::Null);
    let op = Op::deserialize(value)
        .map_err(|_| ApiError::bad_request("unknown operation or bad parameters"));
    (id, op)
}

fn reply(id: Value, result: Result<Value, ApiError>) -> Value {
    match result {
        Ok(result) => json!({ "id": id, "ok": true, "result": result }),
        Err(error) => json!({ "id": id, "ok": false, "error": error }),
    }
}

fn to_value<T: serde::Serialize>(v: T) -> Result<Value, ApiError> {
    serde_json::to_value(v).map_err(|_| ApiError::new(ErrorCode::Internal, "internal error"))
}

async fn run(backend: &dyn Backend, op: Op) -> Result<Value, ApiError> {
    match op {
        Op::Auth { .. } => Err(ApiError::bad_request("already authenticated")),
        Op::Subscribe => Err(ApiError::new(ErrorCode::Conflict, "already subscribed")),
        Op::StartScan(r) => to_value(ops::start_scan(backend, r).await?),
        Op::ListScans => to_value(backend.list_scans().await?),
        Op::GetScan { id } => to_value(backend.get_scan(id).await?),
        Op::CancelScan { id } => to_value(backend.cancel_scan(id).await?),
        Op::Search(q) => to_value(ops::search(backend, q).await?),
        Op::LookupHash { hash } => to_value(ops::lookup_hash(backend, &hash).await?),
        Op::Nodes => to_value(backend.nodes().await?),
        Op::Detections => to_value(backend.detections(SearchQuery::MAX_LIMIT).await?),
        Op::Quotas => to_value(backend.quotas().await?),
        Op::PauseScan { id } => to_value(backend.pause_scan(id).await?),
        Op::ResumeScan { id } => to_value(backend.resume_scan(id).await?),
        Op::QuarantineItems => to_value(backend.quarantine_items().await?),
        Op::TickItem { id, on } => to_value(backend.tick_item(id, on).await?),
        Op::Apply(r) => to_value(ops::apply(backend, r).await?),
        Op::Checklist => to_value(backend.checklist().await?),
        Op::TickChecklist { id, on } => to_value(ops::tick_checklist(backend, id, on).await?),
    }
}

/// Stops the event forwarder when the connection ends.
struct Forwarder(JoinHandle<()>);

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn forward(backend: &dyn Backend, out: mpsc::Sender<Value>) -> Forwarder {
    let mut rx = backend.subscribe();
    Forwarder(tokio::spawn(async move {
        loop {
            let event = match rx.recv().await {
                Ok(e) => e,
                Err(RecvError::Lagged(missed)) => Event::Lagged { missed },
                Err(RecvError::Closed) => break,
            };
            if out.send(json!({ "event": event })).await.is_err() {
                break;
            }
        }
    }))
}

async fn connection(
    stream: TcpStream,
    backend: Arc<dyn Backend>,
    token: Token,
    slots: Arc<Semaphore>,
    evicted: oneshot::Receiver<()>,
) -> io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let (out, mut outbox) = mpsc::channel::<Value>(64);
    let writer = tokio::spawn(async move {
        while let Some(value) = outbox.recv().await {
            let mut line = value.to_string();
            line.push('\n');
            match timeout(WRITE_TIMEOUT, write.write_all(line.as_bytes())).await {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
    });
    let result = converse(&mut reader, &out, &*backend, &token, slots, evicted).await;
    drop(out);
    let _ = writer.await;
    result
}

async fn converse<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mpsc::Sender<Value>,
    backend: &dyn Backend,
    token: &Token,
    slots: Arc<Semaphore>,
    evicted: oneshot::Receiver<()>,
) -> io::Result<()> {
    let gone = |_| io::Error::from(io::ErrorKind::BrokenPipe);

    // `evicted` resolves when the accept loop drops this connection's sender.
    let first = tokio::select! {
        first = timeout(AUTH_TIMEOUT, read_line(reader)) => first,
        _ = evicted => return Ok(()),
    };
    let Ok(Ok(Some(first))) = first else {
        return Ok(());
    };
    let (id, op) = parse(&first);
    if !matches!(op, Ok(Op::Auth { token: t }) if token.matches(&t)) {
        let e = ApiError::new(ErrorCode::Unauthorized, "authenticate first");
        out.send(reply(id, Err(e))).await.map_err(gone)?;
        return Ok(());
    }
    let Ok(_slot) = slots.try_acquire_owned() else {
        let e = ApiError::new(ErrorCode::Unavailable, "too many connections");
        out.send(reply(id, Err(e))).await.map_err(gone)?;
        return Ok(());
    };
    let hello = json!({ "api_version": crate::API_VERSION });
    out.send(reply(id, Ok(hello))).await.map_err(gone)?;

    let mut events = None;
    loop {
        let line = tokio::select! {
            line = read_line(reader) => line,
            () = out.closed() => return Ok(()),
        };
        let line = match line {
            Ok(Some(line)) => line,
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let e = ApiError::new(ErrorCode::PayloadTooLarge, "line too long");
                out.send(reply(Value::Null, Err(e))).await.map_err(gone)?;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let (id, op) = parse(&line);
        match op {
            Ok(Op::Subscribe) if events.is_none() => {
                // Reply first so the acknowledgement precedes any event.
                let pending = forward_after_ack(backend, out, id).await.map_err(gone)?;
                events = Some(pending);
            }
            Ok(op) => {
                let result = run(backend, op).await;
                out.send(reply(id, result)).await.map_err(gone)?;
            }
            Err(e) => out.send(reply(id, Err(e))).await.map_err(gone)?,
        }
    }
}

async fn forward_after_ack(
    backend: &dyn Backend,
    out: &mpsc::Sender<Value>,
    id: Value,
) -> Result<Forwarder, mpsc::error::SendError<Value>> {
    // Reserve the ack's place in the queue before the forwarder can send.
    let slot = out
        .reserve()
        .await
        .map_err(|_| mpsc::error::SendError(Value::Null))?;
    let forwarder = forward(backend, out.clone());
    slot.send(reply(id, Ok(Value::Null)));
    Ok(forwarder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_keeps_the_id_even_when_the_op_is_bad() {
        let (id, op) = parse(br#"{"id":"abc","op":"explode"}"#);
        assert_eq!(id, "abc");
        assert!(op.is_err());
        let (id, op) = parse(b"not json");
        assert!(id.is_null() && op.is_err());
        let (_, op) = parse(b"[1]");
        assert!(op.is_err());
    }

    #[test]
    fn parse_reads_every_operation() {
        for line in [
            r#"{"op":"auth","params":{"token":"t"}}"#,
            r#"{"op":"start_scan","params":{"paths":["a"]}}"#,
            r#"{"op":"list_scans"}"#,
            r#"{"op":"get_scan","params":{"id":1}}"#,
            r#"{"op":"cancel_scan","params":{"id":1}}"#,
            r#"{"op":"search","params":{"q":"a"}}"#,
            r#"{"op":"lookup_hash","params":{"hash":"a"}}"#,
            r#"{"op":"nodes"}"#,
            r#"{"op":"detections"}"#,
            r#"{"op":"quotas"}"#,
            r#"{"op":"pause_scan","params":{"id":1}}"#,
            r#"{"op":"resume_scan","params":{"id":1}}"#,
            r#"{"op":"quarantine_items"}"#,
            r#"{"op":"tick_item","params":{"id":1,"on":true}}"#,
            r#"{"op":"apply","params":{"action":"restore","ids":[1],"confirm":true}}"#,
            r#"{"op":"checklist"}"#,
            r#"{"op":"tick_checklist","params":{"id":"a","on":false}}"#,
            r#"{"op":"subscribe"}"#,
        ] {
            assert!(parse(line.as_bytes()).1.is_ok(), "{line}");
        }
    }

    #[tokio::test]
    async fn read_line_is_bounded() {
        let mut ok: &[u8] = b"one\ntwo";
        assert_eq!(read_line(&mut ok).await.unwrap().unwrap(), b"one\n");
        assert_eq!(read_line(&mut ok).await.unwrap().unwrap(), b"two");
        assert!(read_line(&mut ok).await.unwrap().is_none());
        let long = vec![b'x'; MAX_LINE + 10];
        let e = read_line(&mut long.as_slice()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }
}
