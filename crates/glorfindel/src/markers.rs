//! `glorfindel scan --markers` and `glorfindel markers`.
//!
//! NOTE(2026-12-31, Claude; the hidden file per folder is alvonellos's idea): a
//! scan promises only to read, so markers have to be asked for each time. System
//! folders are left out by the same rules that protect them from quarantine.

use glorfindel_core::Error;
use glorfindel_core::config::Config;
use glorfindel_core::ledger::Event;
use glorfindel_core::marker::{self, FILE_NAME, Found, Match};
use glorfindel_core::meta::now;
use glorfindel_core::paths::{display, encode, tidy};
use glorfindel_core::scan::excluded;
use glorfindel_core::store::Store;
use glorfindel_quarantine::Protection;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// What `glorfindel markers` can do.
#[derive(Clone, Debug, clap::Subcommand)]
pub enum Action {
    /// Compare the markers in a folder, and below it, with the ledger.
    Check {
        /// The folder.
        folder: PathBuf,
    },
    /// Take every marker out of a folder and the folders below it.
    Remove {
        /// The folder.
        folder: PathBuf,
    },
}

/// Mark the folders of a finished scan.
pub fn write(
    store: &mut Store,
    config: &Config,
    roots: &[PathBuf],
    out: &mut dyn Write,
) -> Result<(), Error> {
    let protect = Protection::system();
    // The ledger may know files from before a folder was excluded.
    let exclude = excluded(store, config);
    let (mut marked, mut left_out, mut failed) = (0, 0, 0);
    let finished = now();
    for root in roots {
        let root = tidy(root).map_err(|e| Error::io(root, e))?;
        let allowed = |folder: &Path| {
            !protect.is_protected(folder) && !exclude.iter().any(|e| folder.starts_with(e))
        };
        let written = marker::write(&store.index, &root, finished, allowed)?;
        marked += written.marked;
        left_out += written.left_out;
        failed += written.failed;
    }
    let text = format!("{marked} folders marked, {left_out} left out, {failed} failed");
    // Adding files to someone's folders belongs in the history.
    store.record(vec![Event::Note {
        text: format!("Folder markers ({FILE_NAME}): {text}"),
    }])?;
    writeln!(out, "markers      {text}").map_err(|e| Error::io("output", e))
}

/// Run `glorfindel markers`. The code is 1 if anything is not as recorded.
pub fn run(
    action: Action,
    store: &mut Store,
    config: &Config,
    out: &mut dyn Write,
) -> Result<io::Result<u8>, Error> {
    match action {
        Action::Check { folder } => check(store, &folder, out),
        Action::Remove { folder } => {
            let top = tidy(&folder).map_err(|e| Error::io(&folder, e))?;
            let (removed, failed) = marker::remove(&top, &excluded(store, config));
            store.record(vec![Event::Note {
                text: format!("Folder markers ({FILE_NAME}): {removed} removed, {failed} failed"),
            }])?;
            let line = writeln!(out, "{removed} markers removed, {failed} failed");
            Ok(line.map(|()| u8::from(failed > 0)))
        }
    }
}

fn check(store: &Store, folder: &Path, out: &mut dyn Write) -> Result<io::Result<u8>, Error> {
    let top = tidy(folder).map_err(|e| Error::io(folder, e))?;
    let mut lines = Vec::new();
    // Useful even on a computer that never scanned this drive.
    if let Found::Marker(marker) = marker::find(&top) {
        lines.push(format!(
            "This folder says: scanned {}, {} files, {} unreadable.",
            crate::date(marker.scanned),
            marker.files,
            marker.unreadable
        ));
    }
    let (mut same, mut other) = (0, 0);
    marker::check(&store.index, &top, |folder, result| {
        let problem = match result {
            Match::Same => {
                same += 1;
                return;
            }
            Match::Different => "different",
            Match::Missing => "no marker",
            Match::Other => "not ours",
        };
        other += 1;
        lines.push(format!("{problem:<9}  {}", display(&encode(folder))));
    })?;
    lines.push(match same + other {
        0 => "The ledger has no files in this folder, so nothing could be compared.".into(),
        _ => format!("{same} folders match the ledger, {other} do not."),
    });
    lines.push("A marker is only a hint. Anyone can write one.".into());
    let done = writeln!(out, "{}", lines.join("\n"));
    Ok(done.map(|()| u8::from(same == 0 || other > 0)))
}
