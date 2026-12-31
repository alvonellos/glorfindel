//! Moving files: quarantine, restore, purge and crash recovery.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::audit::{Action, AuditEvent, AuditLog};
use crate::model::{Error, Item, State};
use crate::protect::Protection;
use crate::store::Store;
use crate::trust::{SystemTrust, TrustCheck};
use crate::vault;

/// Whether ticked items may be acted on without a person.
#[derive(Debug, Clone, Copy, Default)]
pub struct Policy {
    /// Off by default. alvonellos turns this on once the definitions are trusted.
    pub automatic: bool,
}

/// Proof that specific items were approved.
#[derive(Debug, Clone)]
pub struct Confirmation(HashSet<i64>);

impl Confirmation {
    /// A person pressed "yes" on exactly these ids.
    pub fn by_user(ids: impl IntoIterator<Item = i64>) -> Self {
        Self(ids.into_iter().collect())
    }

    /// Approve the ticked items without a person, if the policy allows it.
    pub fn from_policy(policy: Policy, pending: &[Item]) -> Option<Self> {
        policy.automatic.then(|| {
            Self::by_user(
                pending
                    .iter()
                    .filter(|i| i.selected && i.state == State::Flagged)
                    .map(|i| i.id),
            )
        })
    }

    fn require(&self, id: i64) -> Result<(), Error> {
        if self.0.contains(&id) {
            Ok(())
        } else {
            Err(Error::NotConfirmed(id))
        }
    }
}

/// What happened to one item in a batch: its id and the result.
pub type Outcome = (i64, Result<(), Error>);

/// Performs confirmed actions.
pub struct Engine<'a> {
    store: &'a Store,
    vault: PathBuf,
    protect: Protection,
    audit: &'a dyn AuditLog,
    trust: Box<dyn TrustCheck + 'a>,
}

impl<'a> Engine<'a> {
    /// Create the vault directory (owner-only on Unix) and protect it.
    pub fn new(
        store: &'a Store,
        vault: impl Into<PathBuf>,
        protect: Protection,
        audit: &'a dyn AuditLog,
    ) -> Result<Self, Error> {
        let vault = vault.into();
        fs::create_dir_all(&vault)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&vault, fs::Permissions::from_mode(0o700))?;
        }
        let vault = vault.canonicalize()?;
        let protect = protect.and(&vault);
        Ok(Self {
            store,
            vault,
            protect,
            audit,
            trust: Box::new(SystemTrust::current()),
        })
    }

    /// Replace the signature check, which is [`SystemTrust`] by default.
    pub fn with_trust(mut self, trust: impl TrustCheck + 'a) -> Self {
        self.trust = Box::new(trust);
        self
    }

    /// Move one ticked, confirmed file into the vault.
    pub fn quarantine(&self, id: i64, ok: &Confirmation) -> Result<(), Error> {
        ok.require(id)?;
        let item = self.expect(id, State::Flagged)?;
        if !item.selected {
            return Err(Error::NotSelected(id));
        }
        let result = self.move_to_vault(&item);
        if let Err(e) = &result {
            // `expect` above proved the row was Flagged; keep it that way
            // unless the move stopped half way, which `recover` handles.
            if self.store.get(id)?.state == State::Flagged {
                self.store
                    .finish(id, State::Flagged, Some(&e.to_string()))?;
            }
            self.log(&item, Action::Failed, &e.to_string())?;
        }
        result
    }

    /// Quarantine every pending item that was confirmed. One failure does not
    /// stop the rest.
    pub fn quarantine_selected(&self, ok: &Confirmation) -> Result<Vec<Outcome>, Error> {
        Ok(self
            .store
            .pending()?
            .into_iter()
            .filter(|i| ok.0.contains(&i.id))
            .map(|i| (i.id, self.quarantine(i.id, ok)))
            .collect())
    }

    fn move_to_vault(&self, item: &Item) -> Result<(), Error> {
        let path = self.resolve(&item.path)?;
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_file() {
            return Err(Error::NotRegularFile(path));
        }
        // Asked under the original name, which the tool uses to pick a format.
        // The hash check after the rename still pins the bytes that are moved.
        if self
            .trust
            .is_os_file(&path)
            .map_err(Error::SignatureUnknown)?
        {
            return Err(Error::OsSigned(path));
        }
        let staged = staged_name(&path, item.id);
        if fs::symlink_metadata(&staged).is_ok() {
            return Err(Error::WouldOverwrite(staged));
        }
        let sealed = self
            .vault
            .join(format!("{}-{}.quarantine", item.id, item.sha256));

        // A failed move deletes its own vault copy, so never adopt an old one.
        if fs::symlink_metadata(&sealed).is_ok() {
            return Err(Error::WouldOverwrite(sealed));
        }

        self.log(item, Action::QuarantineStart, "")?;
        self.store.begin(item.id, &staged, &sealed)?;
        let moved = fs::rename(&path, &staged)
            .map_err(Error::from)
            .and_then(|()| {
                // Checked again after the rename: a link may have been swapped in.
                let done = if fs::symlink_metadata(&staged)?.is_file() {
                    vault::seal(&staged, &sealed, &item.sha256)
                        .and_then(|()| remove(&staged).map_err(Error::from))
                } else {
                    Err(Error::NotRegularFile(path.clone()))
                };
                if done.is_err() {
                    // The original is intact under its temporary name. Put it back
                    // and drop the vault copy.
                    let _ = remove(&sealed);
                    publish(&staged, &path)?;
                }
                done
            });
        match moved {
            Ok(()) => {
                self.store.finish(item.id, State::Quarantined, None)?;
                self.log(item, Action::Quarantined, "")
            }
            Err(e) => {
                // Only leave InProgress if the file could not be put back.
                if fs::symlink_metadata(&staged).is_err() {
                    self.store
                        .finish(item.id, State::Flagged, Some(&e.to_string()))?;
                }
                Err(e)
            }
        }
    }

    /// Put a quarantined file back where it was. Never overwrites.
    pub fn restore(&self, id: i64, ok: &Confirmation) -> Result<(), Error> {
        ok.require(id)?;
        let item = self.expect(id, State::Quarantined)?;
        let sealed = self.vault_entry(&item)?;
        if let Ok(there) = fs::symlink_metadata(&item.path) {
            // A crash right after the last restore leaves the file back in place
            // with the row not updated. Finish that instead of refusing for good.
            if !there.is_file() || vault::sha256_file(&item.path)? != item.sha256 {
                return Err(Error::WouldOverwrite(item.path));
            }
            self.store.finish(id, State::Restored, None)?;
            remove(&sealed)?;
            return self.log(&item, Action::Restored, "it was already back");
        }
        let parent = item.path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let temp = parent.join(format!(".glorfindel-restore-{id}"));
        // The row could have been edited: never restore into a protected place.
        self.resolve(&item.path)?;
        self.log(&item, Action::RestoreStart, "")?;
        // Left by a restore that was cut short. The vault still has the file.
        if fs::symlink_metadata(&temp).is_ok() {
            remove(&temp)?;
        }
        vault::unseal(&sealed, &temp, &item.sha256)?;
        if let Err(e) = publish(&temp, &item.path) {
            let _ = fs::remove_file(&temp);
            return Err(e);
        }
        self.store.finish(id, State::Restored, None)?;
        remove(&sealed)?;
        self.log(&item, Action::Restored, "")
    }

    /// Permanently delete a quarantined copy. This cannot be undone.
    pub fn purge(&self, id: i64, ok: &Confirmation) -> Result<(), Error> {
        ok.require(id)?;
        let item = self.expect(id, State::Quarantined)?;
        let sealed = self.vault_entry(&item)?;
        // Only delete what was judged: a swapped or damaged copy is kept.
        vault::verify(&sealed, &item.sha256)?;
        self.log(&item, Action::PurgeStart, "")?;
        remove(&sealed)?;
        self.store.finish(id, State::Purged, None)?;
        self.log(&item, Action::Purged, "")
    }

    /// Repair moves interrupted by a crash or power cut. Call at start-up.
    /// Returns the ids that were repaired.
    pub fn recover(&self) -> Result<Vec<i64>, Error> {
        let mut repaired = Vec::new();
        for item in self.store.list()? {
            if item.state != State::InProgress {
                continue;
            }
            // The row could have been edited, so only touch the two files that a
            // move of this item would have made, and nothing in protected places.
            let (Ok(path), Ok(sealed)) = (self.resolve(&item.path), self.vault_entry(&item)) else {
                continue;
            };
            let staged = staged_name(&path, item.id);
            if item.staged_path.as_ref() != Some(&staged) {
                continue;
            }
            let exists = |p: &Path| fs::symlink_metadata(p).is_ok();
            let state = if exists(&staged) {
                // The original still exists: undo, and discard a partial copy.
                // Something new may be at the original path. Leave this one
                // for a person and carry on with the rest.
                if publish(&staged, &item.path).is_err() {
                    continue;
                }
                if exists(&sealed) {
                    remove(&sealed)?;
                }
                State::Flagged
            } else if !exists(&item.path) && exists(&sealed) {
                State::Quarantined
            } else {
                State::Flagged
            };
            self.store.finish(item.id, state, None)?;
            self.log(&item, Action::Recovered, state.as_str())?;
            repaired.push(item.id);
        }
        Ok(repaired)
    }

    fn expect(&self, id: i64, state: State) -> Result<Item, Error> {
        let item = self.store.get(id)?;
        if item.state != state {
            return Err(Error::WrongState {
                id,
                state: item.state,
            });
        }
        Ok(item)
    }

    /// Resolve links in the parent, keep the final name, apply protection.
    fn resolve(&self, path: &Path) -> Result<PathBuf, Error> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(Error::NotRegularFile(path.to_path_buf()));
        };
        let real = parent.canonicalize()?.join(name);
        if !path.is_absolute() || self.protect.is_protected(&real) {
            return Err(Error::Protected(real));
        }
        Ok(real)
    }

    /// The database is not trusted to name arbitrary files for deletion.
    fn vault_entry(&self, item: &Item) -> Result<PathBuf, Error> {
        match &item.vault_path {
            Some(p) if p.parent() == Some(self.vault.as_path()) => Ok(p.clone()),
            other => Err(Error::CorruptVault(other.clone().unwrap_or_default())),
        }
    }

    fn log(&self, item: &Item, action: Action, detail: &str) -> Result<(), Error> {
        self.audit.append(&AuditEvent {
            at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            item: item.id,
            action,
            path: item.path.to_string_lossy().into_owned(),
            sha256: item.sha256.clone(),
            source: item.source.clone(),
            reason: item.reason.clone(),
            detail: detail.to_string(),
        })?;
        Ok(())
    }
}

/// The name a file has while it is being moved to the vault.
fn staged_name(path: &Path, id: i64) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".glorfindel-{id}"));
    path.with_file_name(name)
}

/// Windows refuses to delete read-only files, so clear the flag first.
fn remove(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let mut perms = fs::metadata(path)?.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(path, perms)?;
        }
    }
    fs::remove_file(path)
}

/// Rename without replacing an existing file. A hard link is atomic and fails
/// if the name is taken; filesystems without links fall back to check+rename.
fn publish(from: &Path, to: &Path) -> Result<(), Error> {
    match fs::hard_link(from, to) {
        Ok(()) => Ok(fs::remove_file(from)?),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            Err(Error::WouldOverwrite(to.to_path_buf()))
        }
        Err(_) if fs::symlink_metadata(to).is_err() => Ok(fs::rename(from, to)?),
        Err(_) => Err(Error::WouldOverwrite(to.to_path_buf())),
    }
}
