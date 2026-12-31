//! The `glorfindel` command line.
//!
//! NOTE(2026-12-31, Claude): a plain command line comes first because it can be
//! scripted and tested. The terminal interface in step 4 will call the same
//! engine.
//!
//! Exit codes: 0 for success, 1 for "nothing found" or "not finished yet", 2 for
//! an error, 3 when `check` or `detections` has a detection to report.

mod anchor;
mod check;
mod checks_cmd;
mod markers;
mod net;
mod remediate;

use check::KeyedSource;
use clap::{Parser, Subcommand};
use glorfindel_core::config::Config;
use glorfindel_core::index::{ContentRecord, FileRecord};
use glorfindel_core::paths::{display, encode, tidy};
use glorfindel_core::scan::{self, Options, Progress};
use glorfindel_core::store::Store;
use glorfindel_core::{Error, filetype, hashing, meta};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

pub use remediate::by_name;

/// Hash the files on this computer into a tamper-evident ledger.
///
/// Scanning only reads your files. It never changes or deletes them. Only
/// `scan --markers` adds something: one small hidden file per folder.
/// `check` sends hashes of programs and scripts to the sources you enable.
/// `upload` is the only command that sends a file, and it asks first.
/// `remediate` moves flagged files, but only the ones you confirm.
#[derive(Debug, Parser)]
#[command(name = "glorfindel", version, propagate_version = true)]
pub struct Args {
    /// Folder for the ledger, index and settings.
    #[arg(long, global = true, env = "GLORFINDEL_DATA")]
    pub data_dir: Option<PathBuf>,
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The available commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan this computer, or only the given folders. Continues an interrupted scan.
    Scan {
        /// Folders or files to scan. Default: every local disk.
        paths: Vec<PathBuf>,
        /// Read every file completely, even if it looks unchanged.
        #[arg(long)]
        full: bool,
        /// Start over instead of continuing an interrupted scan.
        #[arg(long)]
        restart: bool,
        /// Stop after this many files and continue next time.
        #[arg(long)]
        limit: Option<u64>,
        /// On Windows, use the High performance power plan while scanning, then
        /// put the old plan back.
        #[arg(long)]
        boost: bool,
        /// Afterwards, leave a small hidden file in each folder that says when it
        /// was scanned. System folders are left out.
        #[arg(long)]
        markers: bool,
    },
    /// Check or remove the files that `scan --markers` leaves in folders.
    Markers {
        /// What to do.
        #[command(subcommand)]
        action: markers::Action,
    },
    /// Show totals and the last finished scan.
    Status,
    /// Show everything known about a file, or about a SHA-256, SHA-1, MD5 or fast hash.
    Lookup {
        /// A hash or the path of a file.
        what: String,
    },
    /// Find recorded files whose path contains some text.
    Search {
        /// The text, in upper or lower case.
        text: String,
        /// Show at most this many.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Find recorded files with similar contents. A match is a clue, not a verdict.
    Similar {
        /// An SSDEEP hash or the path of a file.
        what: String,
        /// Lowest score to show, from 1 to 100.
        #[arg(long, default_value_t = 50)]
        at_least: u32,
    },
    /// List the programs and scripts to look up first, and those held back.
    Candidates {
        /// Leave out what this source has already answered.
        #[arg(long, default_value = "virustotal")]
        source: String,
        /// Show at most this many.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Ask outside sources about the hashes of programs and scripts waiting.
    Check {
        /// Look up at most this many.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Save an API key in this computer's credential store.
    SetKey {
        /// Which source the key is for.
        source: KeyedSource,
    },
    /// List flagged files, and quarantine, restore or delete those you confirm.
    Remediate {
        /// What to do. Without it, show the list and change no files.
        #[command(subcommand)]
        action: Option<remediate::Action>,
    },
    /// List recorded files that a source called malware or suspicious.
    Detections,
    /// Add a downloaded list of known-bad SHA-256 hashes, as text or CSV.
    ImportHashes {
        /// The text or CSV list.
        file: PathBuf,
        /// Which list it is, shown with each match.
        #[arg(long)]
        name: String,
    },
    /// Upload one file to VirusTotal. Asks first. The file is shared with others.
    Upload {
        /// The file to send.
        file: PathBuf,
    },
    /// Check every record in the ledger.
    Verify,
    /// Report browsers, startup items, firewall, DNS and remote access tools. Changes nothing.
    Audit {
        /// Print every finding as JSON instead of the to-do list.
        #[arg(long)]
        json: bool,
        /// File of extension ids known to be bad, one per line.
        #[arg(long)]
        known_bad: Option<PathBuf>,
    },
    /// Show how Malwarebytes Browser Guard would be installed by browser policy.
    BrowserGuard {
        /// Make the changes. Needs administrator rights on Windows and Linux.
        #[arg(long, conflicts_with = "undo")]
        apply: bool,
        /// Take out what --apply added.
        #[arg(long)]
        undo: bool,
    },
    /// Get a public timestamp for every finished part of the ledger.
    ///
    /// Sends one salted hash per part to OpenTimestamps servers, which put it in
    /// the Bitcoin blockchain for free. No file names, hashes or computer names
    /// leave this computer. The proofs can be checked with the standard `ots` tool.
    Anchor {
        /// Finish the current part of the ledger first, so that it is included.
        #[arg(long)]
        seal: bool,
        /// Server to ask. Can be given more than once.
        #[arg(long, default_values = anchor::CALENDARS)]
        calendar: Vec<String>,
    },
    /// Pair this computer with others on the network and share what is known.
    Net {
        /// What to do.
        #[command(subcommand)]
        command: net::NetCommand,
    },
    /// Build the search index again from the ledger.
    Rebuild,
    /// Show the settings in use, or write them to a file for editing.
    Config {
        /// Write the settings file if there is none yet.
        #[arg(long)]
        write: bool,
    },
}

/// Where data is kept unless told otherwise.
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

/// Run one command. Results go to `out`, and progress and warnings to `log`.
pub fn run(args: Args, out: &mut dyn Write, log: &mut dyn Write) -> Result<u8, Error> {
    let folder = args
        .data_dir
        .or_else(default_data_dir)
        .ok_or_else(|| Error::Config("no home folder found, use --data-dir".into()))?;
    let settings = folder.join("glorfindel.toml");
    let done = match args.command {
        Command::Config { write } => show_config(&settings, write, out),
        Command::SetKey { source } => return check::set_key(source),
        Command::Detections => {
            let store = opened(Store::open(&folder), log)?;
            check::detections(&store, out)?
        }
        Command::ImportHashes { file, name } => check::import_hashes(&folder, &file, &name, out)?,
        Command::Upload { file } => check::upload(opened(Store::open(&folder), log)?, &file, out)?,
        Command::Check { limit } => {
            let store = opened(Store::open(&folder), log)?;
            check::check(
                store,
                &folder,
                limit,
                &glorfindel_lookup::secrets::KEYS,
                out,
            )?
        }
        Command::Remediate { action } => {
            let mut store = opened(Store::open(&folder), log)?;
            let protect = glorfindel_quarantine::Protection::system();
            remediate::remediate(&mut store, &folder, action, protect, out)?
        }
        Command::Audit { json, known_bad } => {
            return checks_cmd::audit(json, known_bad.as_deref(), out);
        }
        Command::BrowserGuard { apply, undo } => {
            return checks_cmd::browser_guard(apply, undo, &folder, out);
        }
        Command::Verify => {
            let store = open_checked(&folder)?;
            if store.torn() {
                let _ = writeln!(
                    log,
                    "The last run was cut short and left an unfinished record. \
                     The next scan moves it aside."
                );
            }
            let head = store.head();
            say(out, format_args!("The ledger is intact."))
                .and_then(|()| say(out, format_args!("records  {}", head.count)))
                .and_then(|()| say(out, format_args!("epochs   {}", store.epochs())))
                .and_then(|()| say(out, format_args!("head     {}", head.hex())))
                .map(|()| 0)
        }
        Command::Anchor { seal, calendar } => {
            // Checked completely first, because a timestamp on a damaged history
            // would be worse than none.
            let mut store = open_checked(&folder)?;
            store.repair()?;
            let mut store = opened(Ok(store), log)?;
            if seal {
                store.seal()?;
            }
            anchor::run(&store.seals(), &calendar, out, log)?
        }
        Command::Net { command } => return net::run(command, &folder, out, log),
        Command::Rebuild => {
            let store = opened(Store::rebuild(&folder), log)?;
            let count = store.head().count;
            say(out, format_args!("Rebuilt the index from {count} records.")).map(|()| 0)
        }
        Command::Scan {
            paths,
            full,
            restart,
            limit,
            boost,
            markers,
        } => {
            let roots = if paths.is_empty() {
                scan::whole_computer()?
            } else {
                paths
            };
            let config = Config::load(&settings)?;
            let mut store = opened(Store::open(&folder), log)?;
            let options = Options {
                roots: roots.clone(),
                full,
                restart,
                limit,
            };
            let live = io::stderr().is_terminal();
            let stop = AtomicBool::new(false);
            let result = checks_cmd::scanning(boost, &folder, log, |log| {
                scan::run(&mut store, &config, &options, &stop, &mut |progress| {
                    if live {
                        let files = progress.files();
                        let _ = write!(log, "\r{files} files, {} folders ", progress.folders);
                        let _ = log.flush();
                    }
                })
            })?;
            if live {
                let _ = writeln!(log);
            }
            let shown = show_scan(&result, out);
            if markers && result.finished {
                markers::write(&mut store, &config, &roots, out)?;
            }
            shown
        }
        Command::Markers { action } => {
            let config = Config::load(&settings)?;
            let mut store = opened(Store::open(&folder), log)?;
            markers::run(action, &mut store, &config, out)?
        }
        Command::Status => show_status(&opened(Store::open(&folder), log)?, out),
        Command::Lookup { what } => {
            let store = opened(Store::open(&folder), log)?;
            show_files(&store, &lookup(&store, &what)?, out)
        }
        Command::Search { text, limit } => {
            let store = opened(Store::open(&folder), log)?;
            show_files(&store, &store.index.search(&text, limit)?, out)
        }
        Command::Similar { what, at_least } => {
            let store = opened(Store::open(&folder), log)?;
            similar(&store, &what, at_least, out)?
        }
        Command::Candidates { source, limit } => {
            let store = opened(Store::open(&folder), log)?;
            let (ask, withheld) = store.index.lookup_candidates(&source, limit)?;
            show_candidates(&ask, &withheld, out)
        }
    };
    match done {
        // The reader went away, as in `glorfindel search x | head`. Not a fault.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(0),
        done => done.map_err(|e| Error::io("output", e)),
    }
}

fn open_checked(folder: &Path) -> Result<Store, Error> {
    Store::open_with(folder, glorfindel_core::ledger::DEFAULT_EPOCH_BYTES, true)
}

/// Mention a recovery after a crash, so that it never happens silently.
fn opened(store: Result<Store, Error>, log: &mut dyn Write) -> Result<Store, Error> {
    let store = store?;
    if let Some(aside) = store.recovered() {
        let _ = writeln!(
            log,
            "The last run was cut short. Its unfinished record was moved to {}.",
            aside.display()
        );
    }
    Ok(store)
}

fn say(out: &mut dyn Write, line: std::fmt::Arguments<'_>) -> io::Result<()> {
    writeln!(out, "{line}")
}

fn show_config(settings: &Path, write: bool, out: &mut dyn Write) -> io::Result<u8> {
    let config = Config::load(settings).map_err(io::Error::other)?;
    if write && !settings.exists() {
        if let Some(folder) = settings.parent() {
            std::fs::create_dir_all(folder)?;
        }
        std::fs::write(settings, config.to_toml().map_err(io::Error::other)?)?;
        writeln!(out, "Wrote {}", settings.display())?;
    } else {
        writeln!(out, "# {}", settings.display())?;
        write!(out, "{}", config.to_toml().map_err(io::Error::other)?)?;
    }
    Ok(0)
}

fn show_scan(result: &Progress, out: &mut dyn Write) -> io::Result<u8> {
    if result.resumed {
        writeln!(out, "Continued the interrupted scan.")?;
    }
    writeln!(
        out,
        "read         {} files, {} bytes",
        result.hashed, result.bytes
    )?;
    writeln!(out, "unchanged    {} files", result.unchanged)?;
    writeln!(
        out,
        "unreadable   {} files, {} folders",
        result.unreadable, result.closed_folders
    )?;
    writeln!(out, "gone         {} files", result.gone)?;
    match &result.merkle_root {
        Some(root) => writeln!(out, "merkle root  {root}")?,
        None => writeln!(out, "Not finished. Run the same command again to continue.")?,
    }
    Ok(u8::from(!result.finished))
}

fn show_status(store: &Store, out: &mut dyn Write) -> io::Result<u8> {
    let totals = store.index.totals().map_err(io::Error::other)?;
    let head = store.head();
    writeln!(
        out,
        "files        {} ({} unreadable)",
        totals.files, totals.unreadable
    )?;
    writeln!(out, "contents     {} different", totals.contents)?;
    writeln!(
        out,
        "ledger       {} records in {} epochs",
        head.count,
        store.epochs()
    )?;
    writeln!(out, "node         {}", store.node())?;
    match store.index.last_scan().map_err(io::Error::other)? {
        Some(scan) => {
            writeln!(out, "last scan    {}", date(scan.finished))?;
            writeln!(out, "merkle root  {}", scan.merkle_root)?;
        }
        None => writeln!(out, "last scan    never finished")?,
    }
    if store
        .queue
        .unfinished()
        .map_err(io::Error::other)?
        .is_some()
    {
        writeln!(out, "A scan was interrupted. Run it again to continue.")?;
    }
    Ok(0)
}

fn lookup(store: &Store, what: &str) -> Result<Vec<FileRecord>, Error> {
    let by_hash = store.index.by_hash(what)?;
    if !by_hash.is_empty() {
        return Ok(by_hash);
    }
    // A deleted file has no true location any more, so its name is used as given.
    let path = tidy(Path::new(what)).unwrap_or_else(|_| PathBuf::from(what));
    Ok(store.index.file(&encode(&path))?.into_iter().collect())
}

fn show_files(store: &Store, files: &[FileRecord], out: &mut dyn Write) -> io::Result<u8> {
    for file in files {
        writeln!(out, "{}", display(&file.path))?;
        if let Some(content) = &file.content {
            show_content(content, out)?;
            if filetype::disguised(&glorfindel_core::paths::decode(&file.path), &content.mime) {
                writeln!(
                    out,
                    "  warning  this is a program with a harmless-looking name"
                )?;
            }
        }
        if let Some(problem) = &file.problem {
            writeln!(out, "  problem  {problem:?}")?;
        }
        writeln!(out, "  recorded {}", date(file.recorded))?;
        let sha256 = file
            .content
            .as_ref()
            .map_or("", |c| c.digests.sha256.as_str());
        let opinions = store.index.opinions(sha256).map_err(io::Error::other)?;
        for opinion in &opinions {
            let (source, state, detail) = (&opinion.source, opinion.state, &opinion.detail);
            writeln!(out, "  verdict  {source}: {state:?} ({detail})")?;
        }
        if opinions.is_empty() {
            writeln!(out, "  verdict  unknown")?;
        }
    }
    if files.is_empty() {
        writeln!(out, "Nothing found.")?;
    }
    Ok(u8::from(files.is_empty()))
}

fn show_content(content: &ContentRecord, out: &mut dyn Write) -> io::Result<()> {
    let digests = &content.digests;
    writeln!(out, "  type     {} ({} bytes)", content.mime, content.size)?;
    writeln!(out, "  sha256   {}", digests.sha256)?;
    writeln!(out, "  sha1     {}", digests.sha1)?;
    writeln!(out, "  md5      {}", digests.md5)?;
    writeln!(
        out,
        "  ssdeep   {}",
        digests.ssdeep.as_deref().unwrap_or("too large")
    )?;
    writeln!(out, "  fast     {}", content.fast)?;
    if content.secret {
        writeln!(
            out,
            "  secret   seems to hold a password or key, never looked up"
        )?;
    }
    Ok(())
}

fn similar(
    store: &Store,
    what: &str,
    at_least: u32,
    out: &mut dyn Write,
) -> Result<io::Result<u8>, Error> {
    let hash = if hashing::ssdeep::parse(what).is_some() {
        what.to_owned()
    } else {
        let read = meta::open_regular(Path::new(what)).and_then(hashing::hash_reader);
        let contents = read.map_err(|e| Error::io(what, e))?;
        contents.digests.ssdeep.unwrap_or_default()
    };
    let mut lines = Vec::new();
    for (score, content) in store.index.similar(&hash, at_least)? {
        for file in store.index.by_hash(&content.digests.sha256)? {
            lines.push(format!("{score:>3}  {}", display(&file.path)));
        }
    }
    if lines.is_empty() {
        lines.push("Nothing similar found.".into());
        return Ok(writeln!(out, "{}", lines[0]).map(|()| 1));
    }
    Ok(writeln!(out, "{}", lines.join("\n")).map(|()| 0))
}

fn show_candidates(
    ask: &[FileRecord],
    withheld: &[FileRecord],
    out: &mut dyn Write,
) -> io::Result<u8> {
    let list = |files: &[FileRecord], out: &mut dyn Write| {
        files.iter().try_for_each(|file| {
            let sha256 = file
                .content
                .as_ref()
                .map_or("", |c| c.digests.sha256.as_str());
            let tier = file
                .tier
                .map_or_else(String::new, |tier| format!("{tier:?}"));
            writeln!(out, "{sha256}  {tier:<10}  {}", display(&file.path))
        })
    };
    list(ask, out)?;
    if !withheld.is_empty() {
        writeln!(
            out,
            "\nHeld back because they seem to contain a password or key:"
        )?;
        list(withheld, out)?;
    }
    Ok(u8::from(ask.is_empty() && withheld.is_empty()))
}

/// A UTC date and time for people to read.
fn date(millis: meta::Millis) -> String {
    let seconds = millis.div_euclid(1000);
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Days to calendar date, after Howard Hinnant's `civil_from_days`. It counts
    // years from March, which puts the leap day at the end.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

#[cfg(test)]
mod tests;
