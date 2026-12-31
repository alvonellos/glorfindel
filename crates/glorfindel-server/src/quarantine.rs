//! The tick boxes: quarantined files and the after-scan checklist.
//!
//! A tick only changes a row. Files move in [`Quarantine::apply`] alone, for
//! the ids in a request a person confirmed.
// 2026-12-31 Claude (for alvonellos): the safety checks live in
// glorfindel-quarantine; this only connects them to the API.
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use glorfindel_api::{ApplyRequest, ApplyResult, BackendError, QuarantineAction, QuarantineItem};
use glorfindel_core::{ledger::Event as Fact, paths::encode};
use glorfindel_quarantine::{
    Action, AuditEvent, AuditLog, Confirmation, Engine, Error, Finding, Item, Protection, State,
    Store, sha256_file,
};

use crate::{Msg, locked};

/// Detected files brought into the list at once.
pub(crate) const MAX_FLAGGED: usize = 10_000;

/// How long to wait for the ledger before giving up on an action.
const LEDGER_WAIT: Duration = Duration::from_secs(10);

/// Writes every step to the ledger, and waits until it is there.
struct LedgerAudit<'a> {
    store: &'a Store,
    ledger: &'a mpsc::Sender<Msg>,
}

/// The same record the `glorfindel remediate` command writes.
fn fact(row: &Item, action: &str, detail: &str) -> Fact {
    Fact::Remediation {
        item: row.id.to_string(),
        action: action.into(),
        path: encode(&row.path),
        sha256: row.sha256.clone(),
        source: row.source.clone(),
        reason: row.reason.clone(),
        detail: detail.into(),
    }
}

fn action_name(action: Action) -> String {
    serde_json::to_value(action)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

impl AuditLog for LedgerAudit<'_> {
    fn append(&self, event: &AuditEvent) -> std::io::Result<()> {
        let row = self.store.get(event.item).map_err(std::io::Error::other)?;
        let fact = fact(&row, &action_name(event.action), &event.detail);
        let (reply, written) = mpsc::sync_channel(1);
        self.ledger
            .send(Msg::Write(vec![fact], Some(reply)))
            .map_err(|_| std::io::Error::other("the ledger writer has stopped"))?;
        written
            .recv_timeout(LEDGER_WAIT)
            .map_err(std::io::Error::other)?
            .map_err(std::io::Error::other)
    }
}

pub(crate) struct Quarantine {
    store: Mutex<Store>,
    folder: PathBuf,
}

fn internal(e: impl std::fmt::Display) -> BackendError {
    BackendError::Internal(e.to_string())
}

/// Whether the file that was judged is still where it was: `None` if it is,
/// otherwise `"gone"` or `"changed"`. The same rule as `glorfindel remediate`.
fn moved_on(path: &Path, sha256: &str) -> Option<&'static str> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some("gone"),
        Ok(meta) if !meta.is_file() => Some("changed"),
        // A file that can't be read is still a problem, so keep it listed.
        _ => sha256_file(path)
            .is_ok_and(|now| now != sha256)
            .then_some("changed"),
    }
}

fn item(i: Item) -> QuarantineItem {
    let gone = (i.state == State::Flagged)
        .then(|| moved_on(&i.path, &i.sha256))
        .flatten();
    QuarantineItem {
        id: i.id,
        path: i.path.to_string_lossy().into_owned(),
        sha256: i.sha256,
        selected: i.selected,
        state: match i.state {
            State::Flagged => gone.unwrap_or("flagged"),
            State::InProgress => "in_progress",
            State::Quarantined => "quarantined",
            State::Restored => "restored",
            State::Purged => "purged",
        }
        .into(),
        source: i.source,
        reason: i.reason,
        last_error: i.last_error,
    }
}

impl Quarantine {
    pub(crate) fn open(folder: &Path) -> glorfindel_core::Result<Self> {
        let store = Store::open(&folder.join("remediation.sqlite"))
            .map_err(|e| glorfindel_core::Error::Config(format!("quarantine: {e}")))?;
        Ok(Self {
            store: Mutex::new(store),
            folder: folder.to_owned(),
        })
    }

    fn with<T>(
        &self,
        store: &Store,
        ledger: &mpsc::Sender<Msg>,
        task: impl FnOnce(&Engine<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let audit = LedgerAudit { store, ledger };
        let engine = Engine::new(
            store,
            self.folder.join("vault"),
            // Our own ledger and database must never be quarantined.
            Protection::system().and(&self.folder),
            &audit,
        )?;
        task(&engine)
    }

    pub(crate) fn list(
        &self,
        found: &[Finding],
        ledger: &mpsc::Sender<Msg>,
    ) -> Result<Vec<QuarantineItem>, BackendError> {
        let store = locked(&self.store);
        let before = store.list().map_err(internal)?;
        let known: BTreeSet<i64> = before.iter().map(|i| i.id).collect();
        let states: HashMap<(&Path, &str), State> = before
            .iter()
            .map(|i| ((i.path.as_path(), i.sha256.as_str()), i.state))
            .collect();
        let mut relisted = BTreeSet::new();
        for finding in found {
            let state = states.get(&(finding.path.as_path(), finding.sha256.as_str()));
            let fresh = matches!(state, None | Some(State::Purged));
            // The index remembers a file until the next scan, even after it was
            // moved or deleted. Only list, or list again, what is really there.
            if fresh && moved_on(&finding.path, &finding.sha256).is_some() {
                continue;
            }
            if let Some(id) = store.flag(finding).map_err(internal)?
                && fresh
            {
                relisted.insert(id);
            }
        }
        let rows = store.list().map_err(internal)?;
        let new: Vec<Fact> = rows
            .iter()
            .filter(|i| !known.contains(&i.id) || relisted.contains(&i.id))
            .map(|i| fact(i, "flagged", ""))
            .collect();
        if !new.is_empty() {
            // Nothing waits on this: a running scan records it when it ends.
            let _ = ledger.send(Msg::Write(new, None));
        }
        Ok(rows.into_iter().map(item).collect())
    }

    pub(crate) fn tick(&self, id: i64, on: bool) -> Result<QuarantineItem, BackendError> {
        let store = locked(&self.store);
        store.set_selected(id, on).map_err(|e| match e {
            Error::NotFound(_) => BackendError::NotFound,
            other => internal(other),
        })?;
        store.get(id).map(item).map_err(internal)
    }

    /// One result per id.
    pub(crate) fn apply(
        &self,
        request: &ApplyRequest,
        ledger: &mpsc::Sender<Msg>,
    ) -> Result<Vec<ApplyResult>, BackendError> {
        let store = locked(&self.store);
        let ok = Confirmation::by_user(request.ids.iter().copied());
        let repaired = match request.action {
            QuarantineAction::Recover => self.recover(&store, &request.ids, ledger)?,
            _ => Vec::new(),
        };
        let results = request.ids.iter().map(|&id| {
            let error = match request.action {
                QuarantineAction::Recover => (!repaired.contains(&id))
                    .then(|| "could not be repaired; look at the files by hand".into()),
                action => self
                    .with(&store, ledger, |engine| match action {
                        QuarantineAction::Restore => engine.restore(id, &ok),
                        QuarantineAction::Purge => engine.purge(id, &ok),
                        _ => engine.quarantine(id, &ok),
                    })
                    .err()
                    .map(|e| e.to_string()),
            };
            ApplyResult { id, error }
        });
        Ok(results.collect())
    }

    /// Finishes moves that a crash or power cut interrupted. The repair covers
    /// all of them, so the person must have confirmed every one.
    fn recover(
        &self,
        store: &Store,
        confirmed: &[i64],
        ledger: &mpsc::Sender<Msg>,
    ) -> Result<Vec<i64>, BackendError> {
        let rows = store.list().map_err(internal)?;
        let unseen = rows
            .iter()
            .any(|i| i.state == State::InProgress && !confirmed.contains(&i.id));
        if unseen {
            return Err(BackendError::Conflict(
                "confirm every interrupted item; nothing was changed".into(),
            ));
        }
        self.with(store, ledger, |engine| engine.recover())
            .map_err(internal)
    }

    fn checklist_file(&self) -> PathBuf {
        self.folder.join("checklist.json")
    }

    fn read_checklist(&self) -> Result<BTreeSet<String>, BackendError> {
        match std::fs::read(self.checklist_file()) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(internal),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
            Err(e) => Err(internal(e)),
        }
    }

    pub(crate) fn checklist(&self) -> Result<Vec<String>, BackendError> {
        let _one_at_a_time = locked(&self.store);
        Ok(self.read_checklist()?.into_iter().collect())
    }

    pub(crate) fn tick_checklist(&self, id: &str, on: bool) -> Result<Vec<String>, BackendError> {
        let _one_at_a_time = locked(&self.store);
        let mut ticked = self.read_checklist()?;
        if on {
            if ticked.len() >= 1024 {
                return Err(BackendError::Conflict("checklist is full".into()));
            }
            ticked.insert(id.to_owned());
        } else {
            ticked.remove(id);
        }
        let bytes = serde_json::to_vec(&ticked).map_err(internal)?;
        // Replace in one step so a crash cannot leave half a file.
        let temp = self.folder.join("checklist.json.tmp");
        std::fs::write(&temp, bytes).map_err(internal)?;
        std::fs::rename(&temp, self.checklist_file()).map_err(internal)?;
        Ok(ticked.into_iter().collect())
    }
}
