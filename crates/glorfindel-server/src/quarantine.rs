//! The tick boxes: quarantined files and the after-scan checklist.
//!
//! A tick only changes a row. Files move in [`Quarantine::apply`] alone, for
//! the ids in a request a person confirmed.
// 2026-12-31 Claude (for alvonellos): the safety checks live in
// glorfindel-quarantine; this only connects them to the API.
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use glorfindel_api::{ApplyRequest, ApplyResult, BackendError, QuarantineAction, QuarantineItem};
use glorfindel_core::{ledger::Event as Fact, paths::encode};
use glorfindel_quarantine::{
    Action, AuditEvent, AuditLog, Confirmation, Engine, Error, Finding, Item, Protection, Store,
};

use crate::{Msg, locked};

/// Detected files brought into the list at once.
pub(crate) const MAX_FLAGGED: usize = 5000;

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

fn item(i: Item) -> QuarantineItem {
    QuarantineItem {
        id: i.id,
        path: i.path.to_string_lossy().into_owned(),
        sha256: i.sha256,
        selected: i.selected,
        state: match i.state {
            glorfindel_quarantine::State::Flagged => "flagged",
            glorfindel_quarantine::State::InProgress => "in_progress",
            glorfindel_quarantine::State::Quarantined => "quarantined",
            glorfindel_quarantine::State::Restored => "restored",
            glorfindel_quarantine::State::Purged => "purged",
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

    /// Finishes anything a crash or power cut interrupted.
    pub(crate) fn recover(&self, ledger: &mpsc::Sender<Msg>) {
        let store = locked(&self.store);
        if let Err(e) = self.with(&store, ledger, |engine| engine.recover()) {
            eprintln!("glorfindel-server: quarantine recovery: {e}");
        }
    }

    pub(crate) fn list(
        &self,
        found: &[Finding],
        ledger: &mpsc::Sender<Msg>,
    ) -> Result<Vec<QuarantineItem>, BackendError> {
        let store = locked(&self.store);
        let known: BTreeSet<i64> = store
            .list()
            .map_err(internal)?
            .iter()
            .map(|i| i.id)
            .collect();
        for finding in found {
            store.flag(finding).map_err(internal)?;
        }
        let rows = store.list().map_err(internal)?;
        let new: Vec<Fact> = rows
            .iter()
            .filter(|i| !known.contains(&i.id))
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
        let results = request.ids.iter().map(|&id| {
            let outcome = self.with(&store, ledger, |engine| match request.action {
                QuarantineAction::Quarantine => engine.quarantine(id, &ok),
                QuarantineAction::Restore => engine.restore(id, &ok),
                QuarantineAction::Purge => engine.purge(id, &ok),
            });
            ApplyResult {
                id,
                error: outcome.err().map(|e| e.to_string()),
            }
        });
        Ok(results.collect())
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
