//! `glorfindel remediate`: the second pass, which deals with what a scan found.
//!
//! NOTE(2026-12-31, Claude; asked for by alvonellos): one pass scans and another
//! remediates, and a program named `aragorn` starts in the second. The name only
//! picks the mode. Whatever the program is called, nothing is moved, put back or
//! deleted without `--yes` and the numbers of the files it is meant for, because
//! one wrong verdict on a system file could stop a computer from starting.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use glorfindel_core::Error;
use glorfindel_core::ledger::Event;
use glorfindel_core::paths::{decode, display, encode};
use glorfindel_core::score::score;
use glorfindel_core::store::Store;
use glorfindel_core::verdict::State as Opined;
use glorfindel_quarantine::{
    AuditEvent, AuditLog, Confirmation, Engine, Finding, Item, Protection, State, Verdict,
};

/// No limit: the order never changes, so any limit would hide the same files
/// every time.
const FLAG_LIMIT: usize = i64::MAX as usize;

/// What `glorfindel remediate` can do. With none of these it shows the list.
#[derive(Clone, Debug, clap::Subcommand)]
pub enum Action {
    /// Tick files, so that they may be quarantined.
    Tick {
        /// Numbers from the list.
        #[arg(required = true)]
        ids: Vec<i64>,
    },
    /// Untick files, so that they are left alone.
    Untick {
        /// Numbers from the list.
        #[arg(required = true)]
        ids: Vec<i64>,
    },
    /// Show or change the rule that ticks suspicious files by their score.
    ///
    /// The rule only ticks. Nothing moves until you confirm it. Each source that
    /// calls a file malware adds 60, each with doubts 25. A program with a
    /// harmless-looking name adds 20, one that runs or starts by itself 10, and
    /// a change in the last 30 days 10. Files called malware are always ticked.
    Rule {
        /// Tick files with this score or more, from 1 to 100.
        #[arg(long, value_name = "SCORE", value_parser = clap::value_parser!(u8).range(1..=100))]
        tick_from: Option<u8>,
        /// Turn the rule off. Files it ticked stay ticked.
        #[arg(long, conflicts_with = "tick_from")]
        off: bool,
    },
    /// Move ticked files to a vault where they cannot run. Can be undone.
    Quarantine(Confirmed),
    /// Put quarantined files back where they were.
    Restore(Confirmed),
    /// Delete quarantined files for good. Cannot be undone.
    Purge(Confirmed),
    /// Repair moves that were cut short by a crash or a power cut.
    Recover {
        /// Do it. Without this, only show what was cut short.
        #[arg(long)]
        yes: bool,
    },
}

/// Which files, and whether a person really means it.
#[derive(Clone, Debug, clap::Args)]
pub struct Confirmed {
    /// Numbers from the list. Without them, everything that qualifies is shown.
    ids: Vec<i64>,
    /// Do it. Without this, only show what would happen.
    #[arg(long, requires = "ids")]
    yes: bool,
}

/// Make a program called `aragorn` start in remediate mode.
///
/// ```
/// let words = |text: &str| -> Vec<std::ffi::OsString> {
///     glorfindel::by_name(text.split(' ').map(Into::into))
/// };
/// assert_eq!(words("/opt/Aragorn.exe purge 1"), words("/opt/Aragorn.exe remediate purge 1"));
/// assert_eq!(words("glorfindel scan").len(), 2);
/// ```
pub fn by_name(words: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    let mut words: Vec<OsString> = words.into_iter().collect();
    let named = words.first().and_then(|name| Path::new(name).file_stem());
    let remediates = named.is_some_and(|name| name.eq_ignore_ascii_case("aragorn"));
    // The command comes first, except for the one option that may precede it.
    let mut at = 1;
    while let Some(word) = words.get(at) {
        at += match word.to_str() {
            Some("--data-dir") => 2,
            Some(text) if text.starts_with("--data-dir=") => 1,
            _ => break,
        };
    }
    let at = at.min(words.len());
    if remediates && words.get(at).is_none_or(|word| word != "remediate") {
        words.insert(at, "remediate".into());
    }
    words
}

/// Sends every step to the ledger before the next one is taken.
struct Ledger<'a> {
    store: RefCell<&'a mut Store>,
    items: &'a glorfindel_quarantine::Store,
}

impl AuditLog for Ledger<'_> {
    fn append(&self, event: &AuditEvent) -> io::Result<()> {
        // The event's path is made for reading. The ledger wants the exact one.
        let item = self.items.get(event.item).map_err(io::Error::other)?;
        let action = serde_json::to_value(event.action)?;
        self.store
            .borrow_mut()
            .record(vec![Event::Remediation {
                item: event.item.to_string(),
                action: action.as_str().unwrap_or_default().to_owned(),
                path: encode(&item.path),
                sha256: event.sha256.clone(),
                source: event.source.clone(),
                reason: event.reason.clone(),
                detail: event.detail.clone(),
            }])
            .map_err(io::Error::other)
    }
}

fn failed(e: glorfindel_quarantine::Error) -> Error {
    Error::io("remediation.sqlite", io::Error::other(e))
}

/// Whether the file that was judged is still where it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presence {
    Same,
    Changed,
    Gone,
}

fn presence(path: &Path, sha256: &str) -> Presence {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Presence::Gone,
        Ok(meta) if !meta.is_file() => Presence::Changed,
        // A file that can't be read is still a problem, so keep it listed.
        _ => match glorfindel_quarantine::sha256_file(path) {
            Ok(now) if now != sha256 => Presence::Changed,
            _ => Presence::Same,
        },
    }
}

/// Waiting for a decision, and still the file that was judged.
fn waiting(item: &Item) -> bool {
    item.state == State::Flagged && presence(&item.path, &item.sha256) == Presence::Same
}

/// List every file that a source called malicious or suspicious, and tick the
/// malicious ones. A box that a person unticked stays unticked.
fn flag(store: &mut Store, items: &glorfindel_quarantine::Store) -> Result<(), Error> {
    let known: HashMap<(PathBuf, String), State> = items
        .list()
        .map_err(failed)?
        .into_iter()
        .map(|item| ((item.path, item.sha256), item.state))
        .collect();
    for file in store.index.detections(FLAG_LIMIT)? {
        let Some(content) = &file.content else {
            continue;
        };
        let sha256 = &content.digests.sha256;
        let opinions = store.index.opinions(sha256)?;
        let Some(worst) = opinions.iter().max_by_key(|opinion| opinion.state) else {
            continue;
        };
        let verdict = match worst.state {
            Opined::Malicious => Verdict::Bad,
            Opined::Suspicious => Verdict::Suspicious,
            _ => continue,
        };
        let path = decode(&file.path);
        let before = known.get(&(path.clone(), sha256.clone()));
        // The index remembers a file until the next scan, even after it was
        // moved or deleted. Only list, or list again, what is really there.
        if matches!(before, None | Some(State::Purged)) && presence(&path, sha256) != Presence::Same
        {
            continue;
        }
        let finding = Finding::new(&path, sha256, verdict, &worst.source, &worst.detail)
            .with_score(score(&file, &opinions));
        if let Some(id) = items.flag(&finding).map_err(failed)?
            && matches!(before, None | Some(State::Purged))
        {
            store.record(vec![Event::Remediation {
                item: id.to_string(),
                action: "flagged".into(),
                path: file.path.clone(),
                sha256: sha256.clone(),
                source: worst.source.clone(),
                reason: worst.detail.clone(),
                detail: String::new(),
            }])?;
        }
    }
    Ok(())
}

fn show(item: &Item, lines: &mut Vec<String>) {
    let ticked = if item.selected { "x" } else { " " };
    let state = match item.state {
        State::Flagged => match presence(&item.path, &item.sha256) {
            Presence::Same => "flagged",
            Presence::Changed => "changed",
            Presence::Gone => "gone",
        },
        State::InProgress => "interrupted",
        State::Quarantined => "quarantined",
        State::Restored => "restored",
        State::Purged => "purged",
    };
    let path = display(&encode(&item.path));
    lines.push(format!("{:>4} [{ticked}] {state:<11}  {path}", item.id));
    let reason = display(&item.reason);
    lines.push(format!("              {}: {reason}", item.source));
    if let Some(error) = &item.last_error {
        lines.push(format!("              last try: {}", display(error)));
    }
}

fn numbers(ids: &[i64]) -> String {
    let ids: Vec<String> = ids.iter().map(i64::to_string).collect();
    ids.join(" ")
}

/// Run one remediation command on the data in `folder`. The code is 1 when there
/// is still something for a person to do.
pub fn remediate(
    store: &mut Store,
    folder: &Path,
    action: Option<Action>,
    protect: Protection,
    out: &mut dyn Write,
) -> Result<io::Result<u8>, Error> {
    let database = folder.join("remediation.sqlite");
    let items = glorfindel_quarantine::Store::open(&database).map_err(failed)?;
    if let Some(Action::Rule { tick_from, off }) = action {
        return rule(store, &items, tick_from, off, out);
    }
    flag(store, &items)?;
    let ledger = Ledger {
        store: RefCell::new(store),
        items: &items,
    };
    let engine = Engine::new(&items, folder.join("vault"), protect, &ledger).map_err(failed)?;
    let mut lines = Vec::new();
    let code = match action {
        None => list(&items.list().map_err(failed)?, &mut lines),
        // Dealt with above, before anything is flagged under the old rule.
        Some(Action::Rule { .. }) => 0,
        Some(Action::Tick { ids }) => tick(&items, &ids, true, &mut lines),
        Some(Action::Untick { ids }) => tick(&items, &ids, false, &mut lines),
        Some(Action::Recover { yes: false }) => {
            let mut cut_short = items.list().map_err(failed)?;
            cut_short.retain(|item| item.state == State::InProgress);
            for item in &cut_short {
                show(item, &mut lines);
            }
            lines.push(match cut_short.len() {
                0 => "Nothing to repair.".into(),
                _ => "Nothing was changed. Repair with: glorfindel remediate recover --yes".into(),
            });
            u8::from(!cut_short.is_empty())
        }
        Some(Action::Recover { yes: true }) => {
            let repaired = engine.recover().map_err(failed)?;
            lines.push(format!("{} repaired.", repaired.len()));
            0
        }
        Some(Action::Quarantine(which)) => {
            let from = |item: &Item| item.selected && waiting(item);
            let act = |id, ok: &_| engine.quarantine(id, ok);
            confirmed("quarantine", &items, &which, from, act, &mut lines)?
        }
        Some(Action::Restore(which)) => {
            let from = |item: &Item| item.state == State::Quarantined;
            let act = |id, ok: &_| engine.restore(id, ok);
            confirmed("restore", &items, &which, from, act, &mut lines)?
        }
        Some(Action::Purge(which)) => {
            let from = |item: &Item| item.state == State::Quarantined;
            let act = |id, ok: &_| engine.purge(id, ok);
            confirmed("purge", &items, &which, from, act, &mut lines)?
        }
    };
    Ok(writeln!(out, "{}", lines.join("\n")).map(|()| code))
}

/// Show the rule, or change it and note that in the ledger.
fn rule(
    store: &mut Store,
    items: &glorfindel_quarantine::Store,
    tick_from: Option<u8>,
    off: bool,
    out: &mut dyn Write,
) -> Result<io::Result<u8>, Error> {
    let say = |rule: Option<u8>| match rule {
        Some(score) => format!("Suspicious files with a score of {score} or more are ticked."),
        None => "The rule is off. Suspicious files are listed but not ticked.".into(),
    };
    if off || tick_from.is_some() {
        // The ledger first: a rule must not take effect without a record of it.
        store.record(vec![Event::Note {
            text: format!("Removal rule changed: {}", say(tick_from)),
        }])?;
        items.set_rule(tick_from).map_err(failed)?;
    }
    let now = items.rule().map_err(failed)?;
    Ok(writeln!(out, "{}\nNothing moves until you confirm it.", say(now)).map(|()| 0))
}

fn list(items: &[Item], lines: &mut Vec<String>) -> u8 {
    for item in items {
        show(item, lines);
    }
    let interrupted = items.iter().any(|item| item.state == State::InProgress);
    let ticked = items.iter().any(|item| item.selected && waiting(item));
    if items.is_empty() {
        // Not "clean": it may only mean that nothing was looked up yet.
        lines.push("Nothing is flagged. Only files that `check` looked up can be.".into());
    }
    if interrupted {
        lines.push("Repair the interrupted moves with: glorfindel remediate recover".into());
    }
    if ticked {
        lines.push("See what would be moved with: glorfindel remediate quarantine".into());
    }
    u8::from(interrupted || ticked)
}

fn tick(
    items: &glorfindel_quarantine::Store,
    ids: &[i64],
    on: bool,
    lines: &mut Vec<String>,
) -> u8 {
    let mut code = 0;
    for id in ids {
        match items.set_selected(*id, on) {
            Ok(()) => lines.push(format!("{id}: {}", if on { "ticked" } else { "unticked" })),
            Err(e) => {
                lines.push(format!("{id}: {e}"));
                code = 1;
            }
        }
    }
    code
}

/// Show what `verb` would do, or do it when it was confirmed for exact numbers.
///
/// A list of numbers is needed because a bare "yes" could cover files that were
/// flagged after the person last looked.
fn confirmed(
    verb: &str,
    items: &glorfindel_quarantine::Store,
    which: &Confirmed,
    qualifies: impl Fn(&Item) -> bool,
    act: impl Fn(i64, &Confirmation) -> Result<(), glorfindel_quarantine::Error>,
    lines: &mut Vec<String>,
) -> Result<u8, Error> {
    if which.yes {
        let ok = Confirmation::by_user(which.ids.iter().copied());
        let mut code = 0;
        for id in &which.ids {
            match act(*id, &ok) {
                Ok(()) => lines.push(format!("{id}: {verb} done")),
                // One failure doesn't stop the rest.
                Err(e) => {
                    lines.push(format!("{id}: {verb} failed: {}", display(&e.to_string())));
                    code = 1;
                }
            }
        }
        return Ok(code);
    }
    let mut chosen = items.list().map_err(failed)?;
    chosen.retain(|item| qualifies(item) && (which.ids.is_empty() || which.ids.contains(&item.id)));
    for item in &chosen {
        show(item, lines);
    }
    if chosen.is_empty() {
        lines.push(format!("Nothing to {verb}."));
    } else {
        let ids: Vec<i64> = chosen.iter().map(|item| item.id).collect();
        let ids = numbers(&ids);
        lines.push(format!(
            "Nothing was changed. To {verb} these, run: glorfindel remediate {verb} {ids} --yes"
        ));
    }
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use glorfindel_core::verdict::Opinion;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    struct Pc {
        work: TempDir,
        file: PathBuf,
    }

    /// One scanned file that a source has the given opinion about.
    fn pc(state: Opined) -> Pc {
        let work = TempDir::new().unwrap();
        let file = work.path().join("files/tool.sh");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::create_dir_all(work.path().join("data")).unwrap();
        let settings = "discover = false\nhot_folders = []\nexclude = []";
        fs::write(work.path().join("data/glorfindel.toml"), settings).unwrap();
        fs::write(&file, "#!/bin/sh\necho hello\n").unwrap();
        let pc = Pc { work, file };
        let files = pc.file.parent().unwrap().to_str().unwrap().to_owned();
        assert_eq!(pc.run(&["scan", &files]).0, 0);
        let mut store = Store::open(&pc.data()).unwrap();
        let sha256 = store.index.search("tool.sh", 1).unwrap()[0]
            .content
            .as_ref()
            .unwrap()
            .digests
            .sha256
            .clone();
        let opinion = Opinion {
            sha256,
            source: "virustotal".into(),
            state,
            detail: "3 of 70 engines".into(),
            license: String::new(),
            checked: 0,
        };
        store.record(vec![Event::Verdict(opinion)]).unwrap();
        pc
    }

    impl Pc {
        fn data(&self) -> PathBuf {
            self.work.path().join("data")
        }

        fn run(&self, words: &[&str]) -> (u8, String) {
            let data = self.data();
            let first = ["glorfindel", "--data-dir", data.to_str().unwrap()];
            let words = first.iter().chain(words);
            let args = crate::Args::try_parse_from(words).unwrap();
            let (mut out, mut log) = (Vec::new(), Vec::new());
            let code = crate::run(args, &mut out, &mut log).unwrap();
            (code, String::from_utf8(out).unwrap())
        }

        fn remediate(&self, words: &[&str]) -> (u8, String) {
            self.run(&[&["remediate"], words].concat())
        }
    }

    #[test]
    fn nothing_happens_without_an_explicit_yes() {
        let pc = pc(Opined::Malicious);
        for words in [&[][..], &["quarantine"], &["quarantine", "1"]] {
            let (code, text) = pc.remediate(words);
            assert!(code == 1 && text.contains("[x] flagged"), "{text}");
            assert!(pc.file.exists());
        }
        let hint = pc.remediate(&["quarantine"]).1;
        assert!(hint.contains("remediate quarantine 1 --yes"), "{hint}");
        // A yes that names no files is refused before anything runs.
        let bare = ["glorfindel", "remediate", "quarantine", "--yes"];
        assert!(crate::Args::try_parse_from(bare).is_err());
    }

    #[test]
    fn a_file_can_be_quarantined_restored_and_purged() {
        let pc = pc(Opined::Malicious);
        let before = fs::read(&pc.file).unwrap();
        assert_eq!(pc.remediate(&["quarantine", "1", "--yes"]).0, 0);
        assert!(!pc.file.exists());
        assert!(pc.remediate(&[]).1.contains("quarantined"));

        let (code, text) = pc.remediate(&["restore"]);
        assert!(code == 1 && text.contains("restore 1 --yes") && !pc.file.exists());
        assert_eq!(pc.remediate(&["restore", "1", "--yes"]).0, 0);
        assert_eq!(fs::read(&pc.file).unwrap(), before);

        // Restoring was a decision, so the file is not ticked for removal again.
        assert!(pc.remediate(&["quarantine"]).1.contains("Nothing to"));
        assert_eq!(pc.remediate(&["tick", "1"]).0, 0);
        assert_eq!(pc.remediate(&["quarantine", "1", "--yes"]).0, 0);
        assert_eq!(pc.remediate(&["purge", "1"]).0, 1);
        assert_eq!(pc.remediate(&["purge", "1", "--yes"]).0, 0);
        let vault = fs::read_dir(pc.data().join("vault")).unwrap();
        assert_eq!(vault.count(), 0);
        assert_eq!(pc.remediate(&["restore", "1", "--yes"]).0, 1);

        // The index still remembers the file, but it is gone for good.
        let (code, text) = pc.remediate(&[]);
        assert!(code == 0 && text.contains("purged"), "{text}");
        // The same malware coming back is news.
        fs::write(&pc.file, &before).unwrap();
        let (code, text) = pc.remediate(&[]);
        assert!(code == 1 && text.contains("[x] flagged"), "{text}");
    }

    #[test]
    fn a_flagged_file_that_someone_deleted_is_not_left_waiting() {
        let pc = pc(Opined::Malicious);
        assert_eq!(pc.remediate(&[]).0, 1);
        fs::remove_file(&pc.file).unwrap();
        let (code, text) = pc.remediate(&[]);
        assert!(code == 0 && text.contains("gone"), "{text}");
        assert!(pc.remediate(&["quarantine"]).1.contains("Nothing to"));
    }

    #[test]
    fn every_step_is_in_the_ledger() {
        let pc = pc(Opined::Malicious);
        pc.remediate(&["quarantine", "1", "--yes"]);
        pc.remediate(&["purge", "1", "--yes"]);
        assert_eq!(pc.run(&["verify"]).0, 0);
        let mut text = String::new();
        for entry in fs::read_dir(pc.data().join("ledger")).unwrap() {
            text += &String::from_utf8_lossy(&fs::read(entry.unwrap().path()).unwrap());
        }
        let steps = [
            "flagged",
            "quarantine_start",
            "quarantined",
            "purge_start",
            "purged",
        ];
        let mut from = 0;
        for step in steps {
            let found = text[from..].find(&format!("\"{step}\""));
            from += found.unwrap_or_else(|| panic!("{step} is missing or out of order"));
        }
        assert_eq!(text.matches("\"flagged\"").count(), 1, "flagged only once");
    }

    #[test]
    fn a_doubtful_file_is_listed_but_a_person_must_tick_it() {
        let pc = pc(Opined::Suspicious);
        assert!(pc.remediate(&[]).1.contains("[ ] flagged"));
        let (code, text) = pc.remediate(&["quarantine", "1", "--yes"]);
        assert!(code == 1 && text.contains("not selected"), "{text}");
        assert!(pc.file.exists());
        pc.remediate(&["tick", "1"]);
        assert_eq!(pc.remediate(&["quarantine", "1", "--yes"]).0, 0);
    }

    #[test]
    fn a_rule_ticks_but_never_moves() {
        let pc = pc(Opined::Suspicious);
        assert!(pc.remediate(&["rule"]).1.contains("rule is off"));
        // One source with doubts and a file made a moment ago: 25 + 10.
        assert!(pc.remediate(&[]).1.contains("(score 35)"));
        pc.remediate(&["rule", "--tick-from", "36"]);
        assert!(pc.remediate(&[]).1.contains("[ ] flagged"));

        let (code, text) = pc.remediate(&["rule", "--tick-from", "35"]);
        assert!(code == 0 && text.contains("score of 35 or more"), "{text}");
        let (code, text) = pc.remediate(&[]);
        assert!(code == 1 && text.contains("[x] flagged"), "{text}");
        assert!(text.contains("rule: 3 of 70 engines (score 35)"), "{text}");
        pc.remediate(&["quarantine"]);
        assert!(pc.file.exists(), "ticking is not confirming");

        assert!(pc.remediate(&["rule", "--off"]).1.contains("rule is off"));
        assert!(pc.remediate(&["rule"]).1.contains("rule is off"));
        assert_eq!(pc.remediate(&["quarantine", "1", "--yes"]).0, 0);
        assert!(!pc.file.exists());
        assert_eq!(pc.run(&["verify"]).0, 0);
    }

    #[test]
    fn a_rule_needs_a_sensible_score() {
        for words in [
            &["--tick-from", "0"][..],
            &["--tick-from", "101"],
            &["--tick-from", "50", "--off"],
        ] {
            let all = [&["glorfindel", "remediate", "rule"], words].concat();
            assert!(crate::Args::try_parse_from(all).is_err(), "{words:?}");
        }
    }

    #[test]
    fn an_unticked_file_stays_unticked() {
        let pc = pc(Opined::Malicious);
        pc.remediate(&[]);
        assert!(pc.remediate(&["untick", "1"]).1.contains("1: unticked"));
        assert!(pc.remediate(&[]).1.contains("[ ] flagged"));
        assert_eq!(pc.remediate(&["quarantine", "1", "--yes"]).0, 1);
        assert!(pc.file.exists());
        assert_eq!(pc.remediate(&["untick", "9"]).0, 1, "no such file");
    }

    #[test]
    fn a_file_that_changed_since_the_verdict_is_left_alone() {
        let pc = pc(Opined::Malicious);
        pc.remediate(&[]);
        fs::write(&pc.file, "#!/bin/sh\necho something else\n").unwrap();
        assert!(pc.remediate(&[]).1.contains("changed"));
        let (code, text) = pc.remediate(&["quarantine", "1", "--yes"]);
        assert!(code == 1 && text.contains("changed since"), "{text}");
        assert!(pc.file.exists());
        assert!(pc.remediate(&[]).1.contains("last try:"));
    }

    #[test]
    fn files_nobody_warned_about_are_not_listed() {
        let pc = pc(Opined::NotFound);
        let (code, text) = pc.remediate(&[]);
        assert!(code == 0 && text.contains("Nothing is flagged"), "{text}");
        assert!(pc.remediate(&["recover"]).1.contains("Nothing to repair"));
    }

    #[test]
    fn the_name_picks_the_mode_and_never_skips_the_yes() {
        let words = |text: &str| by_name(text.split(' ').map(Into::into));
        for name in ["aragorn", "ARAGORN.EXE", "/usr/bin/aragorn"] {
            assert_eq!(words(name).len(), 2, "{name}");
        }
        for name in ["glorfindel", "aragorn-notes", "scan-aragorn"] {
            assert_eq!(words(name).len(), 1, "{name}");
        }
        assert_eq!(words("aragorn remediate").len(), 2, "not twice");
        for text in ["--data-dir D remediate", "--data-dir=D remediate purge 1"] {
            let line = format!("aragorn {text}");
            assert_eq!(words(&line).len(), line.split(' ').count(), "{line}");
        }
        assert_eq!(words("aragorn --data-dir D purge 1")[3], "remediate");
        assert_eq!(words("aragorn --data-dir").len(), 3, "clap explains it");
        let args = crate::Args::try_parse_from(words("aragorn quarantine 1")).unwrap();
        let crate::Command::Remediate { action } = args.command else {
            panic!("wrong mode");
        };
        let Some(Action::Quarantine(which)) = action else {
            panic!("{action:?}");
        };
        assert!(!which.yes);
    }
}
