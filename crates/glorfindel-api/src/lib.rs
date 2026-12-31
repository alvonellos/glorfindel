//! Local JSON / HTTP / socket API for the glorfindel scanner.
//!
//! The terminal interface and other tools on the **same computer** use this to
//! start and follow scans, search results, look up hashes and see the status of
//! each computer. Traffic *between* computers is a different crate.
//!
//! * [`http`]: REST endpoints under `/v1`, plus a WebSocket for live events.
//! * [`socket`]: the same operations as one JSON object per line over TCP.
//! * [`client`]: a typed Rust client for the HTTP side.
//! * [`Backend`]: the trait the scan engine implements. [`MemoryBackend`] is a
//!   ready-made one for tests and interface development.
//!
//! # Safety rules
//! Both servers refuse to listen on anything but loopback, require a
//! [`Token`], and never carry the VirusTotal key (no type has a field for it).
//!
//! # Example
//! ```
//! use std::sync::Arc;
//! use glorfindel_api::{client::Client, http, MemoryBackend, ScanRequest, Token};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let token = Token::generate()?;
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
//! let addr = listener.local_addr()?;
//! tokio::spawn(http::serve(listener, Arc::new(MemoryBackend::new()), token.clone()));
//!
//! let client = Client::new(addr, token);
//! let scan = client.start_scan(&ScanRequest::new(["C:/Users"])).await?;
//! assert_eq!(client.get_scan(scan.id).await?.id, scan.id);
//! # Ok(())
//! # }
//! ```
// 2026-12-31 Claude (for alvonellos): first version of the local API.

pub mod auth;
pub mod backend;
pub mod client;
pub mod error;
pub mod http;
pub mod ops;
pub mod socket;
pub mod types;

pub use auth::Token;
pub use backend::{Backend, MemoryBackend};
pub use error::{ApiError, BackendError, ErrorCode};
pub use types::*;
