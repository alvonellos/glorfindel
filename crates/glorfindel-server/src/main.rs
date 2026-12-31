//! `glorfindel-server`: the local API on the real engine.
// 2026-12-31 Claude: the terminal interface connects to this.
use std::{net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc};

use clap::Parser;
use glorfindel_api::{Token, http, socket};
use glorfindel_core::config::Config;
use glorfindel_server::EngineBackend;
use tokio::net::TcpListener;

/// Serve the glorfindel API to programs on this computer.
#[derive(Parser)]
#[command(name = "glorfindel-server", version)]
struct Args {
    /// Folder for the ledger, index, settings and token.
    #[arg(long, env = "GLORFINDEL_DATA")]
    data_dir: Option<PathBuf>,
    /// HTTP and WebSocket address. Loopback only.
    #[arg(long, default_value = "127.0.0.1:7878")]
    http: SocketAddr,
    /// JSON-lines socket address. Loopback only.
    #[arg(long, default_value = "127.0.0.1:7879")]
    socket: SocketAddr,
}

/// The same place the `glorfindel` command line uses.
fn default_data_dir() -> Option<PathBuf> {
    let env = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let home = std::env::home_dir();
    let base = if cfg!(windows) {
        env("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        home.map(|home| home.join("Library/Application Support"))
    } else {
        env("XDG_DATA_HOME").or_else(|| home.map(|home| home.join(".local/share")))
    };
    base.map(|base| base.join("glorfindel"))
}

async fn serve(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let folder = args
        .data_dir
        .or_else(default_data_dir)
        .ok_or("no home folder found, use --data-dir")?;
    let settings = folder.join("glorfindel.toml");
    let config = if settings.exists() {
        Config::load(&settings)?
    } else {
        Config::default()
    };
    // Bind first: a port clash should not leave anything behind.
    let web = TcpListener::bind(args.http).await?;
    let raw = TcpListener::bind(args.socket).await?;
    let engine = Arc::new(EngineBackend::open(&folder, config)?);
    let token_file = folder.join("api.token");
    let token = Token::load_or_create(&token_file)?;
    println!("http {}", web.local_addr()?);
    println!("socket {}", raw.local_addr()?);
    println!("token {}", token_file.display());
    tokio::try_join!(
        http::serve(web, engine.clone(), token.clone()),
        socket::serve(raw, engine, token),
    )?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match serve(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("glorfindel-server: {e}");
            ExitCode::FAILURE
        }
    }
}
