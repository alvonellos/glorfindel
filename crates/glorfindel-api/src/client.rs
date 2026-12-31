//! Typed client for the HTTP API and event stream.
// 2026-12-31 Claude: used by the terminal interface.
use std::net::SocketAddr;

use futures_util::{Stream, StreamExt};
use reqwest::{Method, RequestBuilder};
use serde::de::DeserializeOwned;
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest, http::header};

use crate::{
    ApiError, ApplyRequest, ApplyResult, Event, HashReport, NodeStatus, QuarantineItem, ScanInfo,
    ScanRequest, SearchPage, SearchQuery, Tick, Token, error::ErrorBody,
};

/// Why a call failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The server said no.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The request did not get through or the answer made no sense.
    #[error("connection problem: {0}")]
    Transport(String),
}

fn transport(e: impl std::fmt::Display) -> ClientError {
    ClientError::Transport(e.to_string())
}

/// A connection to the local API.
#[derive(Debug, Clone)]
pub struct Client {
    addr: SocketAddr,
    token: Token,
    http: reqwest::Client,
}

impl Client {
    /// A client for the server at `addr`. Nothing is sent yet.
    pub fn new(addr: SocketAddr, token: Token) -> Self {
        // A system proxy must never see the token.
        let http = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap_or_default();
        Self { addr, token, http }
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        let url = format!("http://{}{path}", self.addr);
        self.http
            .request(method, url)
            .bearer_auth(self.token.expose())
    }

    async fn send<T: DeserializeOwned>(&self, r: RequestBuilder) -> Result<T, ClientError> {
        let response = r.send().await.map_err(transport)?;
        if response.status().is_success() {
            response.json().await.map_err(transport)
        } else {
            let status = response.status();
            match response.json::<ErrorBody>().await {
                Ok(body) => Err(body.error.into()),
                Err(_) => Err(transport(format!("HTTP {status}"))),
            }
        }
    }

    /// `POST /v1/scans`.
    pub async fn start_scan(&self, request: &ScanRequest) -> Result<ScanInfo, ClientError> {
        self.send(self.request(Method::POST, "/v1/scans").json(request))
            .await
    }

    /// `GET /v1/scans`.
    pub async fn list_scans(&self) -> Result<Vec<ScanInfo>, ClientError> {
        self.send(self.request(Method::GET, "/v1/scans")).await
    }

    /// `GET /v1/scans/{id}`.
    pub async fn get_scan(&self, id: u64) -> Result<ScanInfo, ClientError> {
        self.send(self.request(Method::GET, &format!("/v1/scans/{id}")))
            .await
    }

    /// `POST /v1/scans/{id}/cancel`.
    pub async fn cancel_scan(&self, id: u64) -> Result<ScanInfo, ClientError> {
        self.send(self.request(Method::POST, &format!("/v1/scans/{id}/cancel")))
            .await
    }

    /// `GET /v1/search`.
    pub async fn search(&self, query: &SearchQuery) -> Result<SearchPage, ClientError> {
        self.send(self.request(Method::GET, "/v1/search").query(query))
            .await
    }

    /// `GET /v1/hashes/{hash}`. Anything that is not a hash is refused here,
    /// so it cannot change the request path.
    pub async fn lookup_hash(&self, hash: &str) -> Result<HashReport, ClientError> {
        let hash = crate::normalize_hash(hash)
            .ok_or_else(|| ApiError::bad_request("hash must be MD5, SHA-1 or SHA-256 hex"))?;
        self.send(self.request(Method::GET, &format!("/v1/hashes/{hash}")))
            .await
    }

    /// `GET /v1/nodes`.
    pub async fn nodes(&self) -> Result<Vec<NodeStatus>, ClientError> {
        self.send(self.request(Method::GET, "/v1/nodes")).await
    }

    /// `POST /v1/scans/{id}/pause`.
    pub async fn pause_scan(&self, id: u64) -> Result<ScanInfo, ClientError> {
        self.send(self.request(Method::POST, &format!("/v1/scans/{id}/pause")))
            .await
    }

    /// `POST /v1/scans/{id}/resume`.
    pub async fn resume_scan(&self, id: u64) -> Result<ScanInfo, ClientError> {
        self.send(self.request(Method::POST, &format!("/v1/scans/{id}/resume")))
            .await
    }

    /// `GET /v1/quarantine`.
    pub async fn quarantine_items(&self) -> Result<Vec<QuarantineItem>, ClientError> {
        self.send(self.request(Method::GET, "/v1/quarantine")).await
    }

    /// `PUT /v1/quarantine/{id}/selected`. Moves nothing.
    pub async fn tick_item(&self, id: i64, on: bool) -> Result<QuarantineItem, ClientError> {
        let path = format!("/v1/quarantine/{id}/selected");
        self.send(self.request(Method::PUT, &path).json(&Tick { on }))
            .await
    }

    /// `POST /v1/quarantine/apply`. Set `confirm` only after a person said yes.
    pub async fn apply(&self, request: &ApplyRequest) -> Result<Vec<ApplyResult>, ClientError> {
        self.send(
            self.request(Method::POST, "/v1/quarantine/apply")
                .json(request),
        )
        .await
    }

    /// `GET /v1/checklist`.
    pub async fn checklist(&self) -> Result<Vec<String>, ClientError> {
        self.send(self.request(Method::GET, "/v1/checklist")).await
    }

    /// `PUT /v1/checklist/{id}`.
    pub async fn tick_checklist(&self, id: &str, on: bool) -> Result<Vec<String>, ClientError> {
        if !crate::valid_checklist_id(id) {
            return Err(ApiError::bad_request("bad checklist id").into());
        }
        let path = format!("/v1/checklist/{id}");
        self.send(self.request(Method::PUT, &path).json(&Tick { on }))
            .await
    }

    /// `GET /v1/detections`.
    pub async fn detections(&self) -> Result<Vec<crate::FileRecord>, ClientError> {
        self.send(self.request(Method::GET, "/v1/detections")).await
    }

    /// `GET /v1/quotas`.
    pub async fn quotas(&self) -> Result<Vec<crate::Quota>, ClientError> {
        self.send(self.request(Method::GET, "/v1/quotas")).await
    }

    /// Live events. The stream ends when the server goes away.
    pub async fn events(
        &self,
    ) -> Result<impl Stream<Item = Result<Event, ClientError>> + Unpin, ClientError> {
        let mut request = format!("ws://{}/v1/events", self.addr)
            .into_client_request()
            .map_err(transport)?;
        let auth = format!("Bearer {}", self.token.expose())
            .parse()
            .map_err(transport)?;
        request.headers_mut().insert(header::AUTHORIZATION, auth);
        let (socket, _) = tokio_tungstenite::connect_async(request)
            .await
            .map_err(transport)?;
        let stream = socket.filter_map(|message| {
            std::future::ready(match message {
                Ok(Message::Text(text)) => {
                    Some(serde_json::from_str(text.as_str()).map_err(transport))
                }
                Ok(_) => None,
                Err(e) => Some(Err(transport(e))),
            })
        });
        Ok(Box::pin(stream))
    }
}
