//! Runs both servers on the in-memory backend, for trying the API by hand and
//! for building the interface before the engine is wired in.
//!
//! `glorfindel-api-demo <token-file> [http-addr] [socket-addr]`
// 2026-12-31 Claude: a smoke-test target, not the product binary.
use std::{path::PathBuf, sync::Arc};

use glorfindel_api::{MemoryBackend, Token, http, socket};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let file = PathBuf::from(args.next().ok_or("usage: <token-file> [http] [socket]")?);
    let http_addr = args.next().unwrap_or_else(|| "127.0.0.1:7878".into());
    let socket_addr = args.next().unwrap_or_else(|| "127.0.0.1:7879".into());

    let token = Token::load_or_create(&file)?;
    let backend = Arc::new(MemoryBackend::new());
    let web = TcpListener::bind(&http_addr).await?;
    let raw = TcpListener::bind(&socket_addr).await?;
    println!("http {}\nsocket {}", web.local_addr()?, raw.local_addr()?);
    tokio::try_join!(
        http::serve(web, backend.clone(), token.clone()),
        socket::serve(raw, backend, token),
    )?;
    Ok(())
}
