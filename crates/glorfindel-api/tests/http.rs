//! HTTP API over a real socket: every route, every refusal.
mod common;

use common::{Server, file, server};
use glorfindel_api::{Verdict, http::MAX_BODY};
use reqwest::{Method, RequestBuilder, StatusCode, header};
use serde_json::{Value, json};

fn req(s: &Server, method: Method, path: &str) -> RequestBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .request(method, format!("http://{}{path}", s.http))
        .bearer_auth(s.token.expose())
}

async fn call(r: RequestBuilder) -> (StatusCode, Value) {
    let response = r.send().await.unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}

#[tokio::test]
async fn scan_lifecycle() {
    let s = server().await;
    let (status, scan) =
        call(req(&s, Method::POST, "/v1/scans").json(&json!({"paths": ["C:/x"]}))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(scan["state"], "queued");
    let (status, list) = call(req(&s, Method::GET, "/v1/scans")).await;
    assert_eq!(
        (status, list.as_array().unwrap().len()),
        (StatusCode::OK, 1)
    );
    let (_, one) = call(req(&s, Method::GET, "/v1/scans/1")).await;
    assert_eq!(one["paths"], json!(["C:/x"]));
    let (status, cancelled) = call(req(&s, Method::POST, "/v1/scans/1/cancel")).await;
    assert_eq!(
        (status, &cancelled["state"]),
        (StatusCode::OK, &json!("cancelled"))
    );
    let (status, again) = call(req(&s, Method::POST, "/v1/scans/1/cancel")).await;
    assert_eq!((status, code(&again)), (StatusCode::CONFLICT, "conflict"));
}

#[tokio::test]
async fn search_lookup_and_nodes() {
    let s = server().await;
    call(req(&s, Method::POST, "/v1/scans").json(&json!({"paths": ["/x"]}))).await;
    for name in ["/x/a.exe", "/x/b.exe"] {
        s.backend
            .add_file(1, file(name, Verdict::KnownBad))
            .unwrap();
    }
    let (status, page) = call(req(&s, Method::GET, "/v1/search?q=exe&limit=1")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"][0]["path"], "/x/a.exe");
    let next = page["next_cursor"].as_str().unwrap();
    let (_, page) = call(req(
        &s,
        Method::GET,
        &format!("/v1/search?q=exe&cursor={next}"),
    ))
    .await;
    assert_eq!(page["items"][0]["path"], "/x/b.exe");
    assert_eq!(page["next_cursor"], Value::Null);

    let hash = "D".repeat(64);
    let (status, report) = call(req(&s, Method::GET, &format!("/v1/hashes/{hash}"))).await;
    assert_eq!(
        (status, &report["verdict"]),
        (StatusCode::OK, &json!("known_bad"))
    );
    assert_eq!(report["hash"], hash.to_lowercase());

    let (status, nodes) = call(req(&s, Method::GET, "/v1/nodes")).await;
    assert_eq!(
        (status, &nodes[0]["role"]),
        (StatusCode::OK, &json!("leader"))
    );
}

#[tokio::test]
async fn health_needs_no_token_but_everything_else_does() {
    let s = server().await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{}", s.http);
    let health = client
        .get(format!("{base}/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    for (method, path) in [
        (Method::GET, "/v1/scans"),
        (Method::POST, "/v1/scans"),
        (Method::GET, "/v1/scans/1"),
        (Method::POST, "/v1/scans/1/cancel"),
        (Method::GET, "/v1/search?q=a"),
        (Method::GET, "/v1/hashes/abc"),
        (Method::GET, "/v1/nodes"),
        (Method::GET, "/v1/detections"),
        (Method::GET, "/v1/quotas"),
        (Method::GET, "/v1/events"),
    ] {
        let url = format!("{base}{path}");
        let none = client.request(method.clone(), &url);
        let wrong = client
            .request(method.clone(), &url)
            .bearer_auth("0".repeat(64));
        let basic = client
            .request(method, &url)
            .header("authorization", s.token.expose());
        for r in [none, wrong, basic] {
            let (status, body) = call(r).await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::UNAUTHORIZED, "unauthorized"),
                "{path}"
            );
        }
    }
}

#[tokio::test]
async fn browsers_and_foreign_hosts_are_refused_even_with_the_token() {
    let s = server().await;
    for (name, value) in [
        (header::ORIGIN, "http://evil.example"),
        (header::ORIGIN, "http://localhost"),
        (header::HOST, "evil.example"),
    ] {
        for path in ["/v1/nodes", "/v1/health", "/nope"] {
            let (status, body) = call(req(&s, Method::GET, path).header(name.clone(), value)).await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::FORBIDDEN, "forbidden"),
                "{value}"
            );
        }
    }
    assert!(s.backend_is_untouched().await);
}

trait Untouched {
    async fn backend_is_untouched(&self) -> bool;
}

impl Untouched for Server {
    async fn backend_is_untouched(&self) -> bool {
        use glorfindel_api::Backend;
        self.backend.list_scans().await.unwrap().is_empty()
    }
}

#[tokio::test]
async fn bad_input_gets_the_common_error_shape() {
    let s = server().await;
    let cases = [
        (
            req(&s, Method::POST, "/v1/scans").body("{"),
            400,
            "bad_request",
        ),
        (
            req(&s, Method::POST, "/v1/scans").json(&json!({"paths": []})),
            400,
            "bad_request",
        ),
        (
            req(&s, Method::POST, "/v1/scans").json(&json!({"paths": ["a"], "x": 1})),
            400,
            "bad_request",
        ),
        (req(&s, Method::GET, "/v1/scans/abc"), 400, "bad_request"),
        (
            req(&s, Method::POST, "/v1/scans/abc/cancel"),
            400,
            "bad_request",
        ),
        (req(&s, Method::GET, "/v1/scans/7"), 404, "not_found"),
        (req(&s, Method::GET, "/v1/search"), 400, "bad_request"),
        (req(&s, Method::GET, "/v1/search?q="), 400, "bad_request"),
        (
            req(&s, Method::GET, "/v1/search?q=a&limit=x"),
            400,
            "bad_request",
        ),
        (
            req(&s, Method::GET, "/v1/search?q=a&cursor=x"),
            400,
            "bad_request",
        ),
        (req(&s, Method::GET, "/v1/hashes/zz"), 400, "bad_request"),
        (req(&s, Method::GET, "/v1/nothing"), 404, "not_found"),
        (
            req(&s, Method::DELETE, "/v1/scans"),
            405,
            "method_not_allowed",
        ),
        (
            req(&s, Method::POST, "/v1/scans").body(vec![b' '; MAX_BODY + 1]),
            413,
            "payload_too_large",
        ),
    ];
    for (r, status, expected) in cases {
        let (got, body) = call(r).await;
        assert_eq!((got.as_u16(), code(&body)), (status, expected), "{body}");
    }
}

#[tokio::test]
async fn health_reports_the_api_version() {
    let s = server().await;
    let (_, body) = call(req(&s, Method::GET, "/v1/health")).await;
    assert_eq!(body["api_version"], glorfindel_api::API_VERSION);
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_never_finishes_its_request_is_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let s = server().await;
    let mut slow = tokio::net::TcpStream::connect(s.http).await.unwrap();
    slow.write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    let mut answer = Vec::new();
    slow.read_to_end(&mut answer).await.unwrap();
    assert!(!answer.starts_with(b"HTTP/1.1 200"));
}
