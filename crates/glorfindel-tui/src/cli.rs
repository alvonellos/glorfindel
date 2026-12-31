//! Command line options.

use std::net::SocketAddr;
use std::path::PathBuf;

/// Printed by `--help` and after a mistake.
pub const USAGE: &str =
    "usage: glorfindel-tui [--demo | --mock] [--once] [--addr 127.0.0.1:7878] [--token-file PATH]
  --demo        use built-in sample data instead of a running glorfindel-server
  --mock        run a pretend server with invented files, for testing
  --once        print one frame and exit
  --addr        where glorfindel-server listens
  --token-file  its token file (default: api.token in the glorfindel data folder)";

/// What was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Use sample data.
    pub demo: bool,
    /// Talk to a built-in pretend server.
    pub mock: bool,
    /// Print one frame.
    pub once: bool,
    /// Show usage.
    pub help: bool,
    /// Server address.
    pub addr: SocketAddr,
    /// Token file, if given.
    pub token_file: Option<PathBuf>,
}

/// Reads the arguments that follow the program name.
///
/// ```
/// use glorfindel_tui::cli::parse;
/// assert!(parse(["--demo"]).unwrap().demo);
/// assert!(parse(["--addr", "nonsense"]).is_err());
/// ```
pub fn parse<I: IntoIterator<Item = S>, S: Into<String>>(args: I) -> Result<Options, String> {
    let mut o = Options {
        demo: false,
        mock: false,
        once: false,
        help: false,
        addr: SocketAddr::from(([127, 0, 0, 1], 7878)),
        token_file: None,
    };
    let mut args = args.into_iter().map(Into::into);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--demo" => o.demo = true,
            "--mock" => o.mock = true,
            "--once" => o.once = true,
            "--help" | "-h" => o.help = true,
            "--addr" => {
                let v = args.next().ok_or("--addr needs a value")?;
                o.addr = v.parse().map_err(|_| format!("not an address: {v}"))?;
                // The token travels unencrypted, so it must not leave this computer.
                if !o.addr.ip().is_loopback() {
                    return Err("--addr must be on this computer".to_string());
                }
            }
            "--token-file" => {
                o.token_file = Some(args.next().ok_or("--token-file needs a value")?.into())
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok(o)
}

/// Where `glorfindel-server` keeps its token unless told otherwise. This
/// mirrors the server's data folder.
pub fn default_token_file() -> Option<PathBuf> {
    let env = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let home = std::env::home_dir();
    let base = if cfg!(windows) {
        env("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        home.map(|h| h.join("Library/Application Support"))
    } else {
        env("XDG_DATA_HOME").or_else(|| home.map(|h| h.join(".local/share")))
    };
    base.map(|b| b.join("glorfindel").join("api.token"))
}
