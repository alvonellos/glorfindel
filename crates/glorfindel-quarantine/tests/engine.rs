//! End-to-end behaviour on temporary folders with harmless files only.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use glorfindel_quarantine::*;

struct Lab {
    dir: tempfile::TempDir,
    store: Store,
    audit: JsonlAudit,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let audit = JsonlAudit::new(dir.path().join("audit.jsonl"));
        let store = Store::open(&dir.path().join("g.db")).unwrap();
        Lab { dir, store, audit }
    }

    fn root(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    fn engine(&self) -> Engine<'_> {
        Engine::new(
            &self.store,
            self.root().join("vault"),
            Protection::none(),
            &self.audit,
        )
        .unwrap()
    }

    fn file(&self, name: &str, content: &[u8]) -> (PathBuf, i64) {
        let p = self.root().join(name);
        fs::write(&p, content).unwrap();
        let id = self.flag(&p, sha256_file(&p).unwrap());
        (p, id)
    }

    fn flag(&self, p: &Path, digest: String) -> i64 {
        let f = Finding::new(p, digest, Verdict::Bad, "test", "r");
        self.store.flag(&f).unwrap().unwrap()
    }

    fn state(&self, id: i64) -> State {
        self.store.get(id).unwrap().state
    }

    fn vault_count(&self) -> usize {
        fs::read_dir(self.root().join("vault")).unwrap().count()
    }
}

fn yes(id: i64) -> Confirmation {
    Confirmation::by_user([id])
}

#[test]
fn quarantine_moves_and_restore_returns_the_exact_bytes() {
    let lab = Lab::new();
    let (p, id) = lab.file("a.bin", b"payload");
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    assert!(!p.exists());
    assert_eq!(lab.state(id), State::Quarantined);
    assert_eq!(lab.vault_count(), 1);
    engine.restore(id, &yes(id)).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"payload");
    assert_eq!(lab.state(id), State::Restored);
    assert!(!lab.store.get(id).unwrap().selected, "not re-quarantined");
    assert_eq!(lab.vault_count(), 0);
    let actions: Vec<_> = lab.audit.read().unwrap().iter().map(|e| e.action).collect();
    use Action::*;
    assert_eq!(
        actions,
        [QuarantineStart, Quarantined, RestoreStart, Restored]
    );
}

#[test]
fn nothing_happens_without_confirmation() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine();
    let other = yes(id + 1);
    assert!(matches!(
        engine.quarantine(id, &other),
        Err(Error::NotConfirmed(_))
    ));
    assert!(matches!(
        engine.restore(id, &other),
        Err(Error::NotConfirmed(_))
    ));
    assert!(matches!(
        engine.purge(id, &other),
        Err(Error::NotConfirmed(_))
    ));
    assert!(p.exists());
}

#[test]
fn unticked_items_are_left_alone() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    lab.store.set_selected(id, false).unwrap();
    assert!(matches!(
        lab.engine().quarantine(id, &yes(id)),
        Err(Error::NotSelected(_))
    ));
    assert!(p.exists());
}

#[test]
fn automatic_action_is_opt_in() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let pending = lab.store.pending().unwrap();
    assert!(Confirmation::from_policy(Policy::default(), &pending).is_none());
    let auto = Confirmation::from_policy(Policy { automatic: true }, &pending).unwrap();
    let results = lab.engine().quarantine_selected(&auto).unwrap();
    assert!(results.len() == 1 && results[0].0 == id && results[0].1.is_ok());
    assert!(!p.exists());
}

#[test]
fn one_failure_does_not_stop_the_batch() {
    let lab = Lab::new();
    let (gone, a) = lab.file("a", b"1");
    let (kept, b) = lab.file("b", b"2");
    fs::remove_file(gone).unwrap();
    let results = lab
        .engine()
        .quarantine_selected(&Confirmation::by_user([a, b]))
        .unwrap();
    assert!(results[0].1.is_err() && results[1].1.is_ok());
    assert!(!kept.exists());
    assert!(lab.store.get(a).unwrap().last_error.is_some());
}

#[test]
fn a_changed_file_is_put_back_untouched() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"before");
    fs::write(&p, b"after").unwrap();
    let err = lab.engine().quarantine(id, &yes(id)).unwrap_err();
    assert!(matches!(err, Error::HashMismatch(_)), "{err}");
    assert_eq!(fs::read(&p).unwrap(), b"after");
    assert_eq!(lab.state(id), State::Flagged);
    assert_eq!(lab.vault_count(), 0);
    assert_eq!(
        fs::read_dir(lab.root())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".a.")
            })
            .count(),
        0,
        "no temporary name left behind"
    );
}

#[test]
fn protected_paths_are_refused() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = Engine::new(
        &lab.store,
        lab.root().join("vault"),
        Protection::none().and(lab.root()),
        &lab.audit,
    )
    .unwrap();
    assert!(matches!(
        engine.quarantine(id, &yes(id)),
        Err(Error::Protected(_))
    ));
    assert!(p.exists());
}

#[test]
fn relative_paths_and_directories_are_refused() {
    let lab = Lab::new();
    let digest = "0".repeat(64);
    let dir = lab.root().join("d");
    fs::create_dir(&dir).unwrap();
    let id = lab.flag(&dir, digest.clone());
    let err = lab.engine().quarantine(id, &yes(id)).unwrap_err();
    assert!(matches!(err, Error::NotRegularFile(_)), "{err}");
    let rel = lab.flag(Path::new("Cargo.toml"), digest);
    assert!(lab.engine().quarantine(rel, &yes(rel)).is_err());
    assert!(Path::new("Cargo.toml").exists());
}

#[cfg(unix)]
#[test]
fn symlinks_are_never_followed() {
    let lab = Lab::new();
    let target = lab.root().join("precious");
    fs::write(&target, b"keep me").unwrap();
    let link = lab.root().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let id = lab.flag(&link, sha256_file(&target).unwrap());
    let err = lab.engine().quarantine(id, &yes(id)).unwrap_err();
    assert!(matches!(err, Error::NotRegularFile(_)), "{err}");
    assert_eq!(fs::read(&target).unwrap(), b"keep me");
}

#[test]
fn restore_never_overwrites() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"old");
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    fs::write(&p, b"new").unwrap();
    assert!(matches!(
        engine.restore(id, &yes(id)),
        Err(Error::WouldOverwrite(_))
    ));
    assert_eq!(fs::read(&p).unwrap(), b"new");
    assert_eq!(lab.state(id), State::Quarantined);
}

#[test]
fn restore_recreates_a_missing_folder() {
    let lab = Lab::new();
    fs::create_dir(lab.root().join("sub")).unwrap();
    let (p, id) = lab.file("sub/a", b"x");
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    fs::remove_dir(lab.root().join("sub")).unwrap();
    engine.restore(id, &yes(id)).unwrap();
    assert_eq!(fs::read(p).unwrap(), b"x");
}

#[test]
fn purge_is_separate_final_and_only_from_quarantine() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine();
    assert!(matches!(
        engine.purge(id, &yes(id)),
        Err(Error::WrongState { .. })
    ));
    assert!(p.exists());
    engine.quarantine(id, &yes(id)).unwrap();
    engine.purge(id, &yes(id)).unwrap();
    assert_eq!(lab.state(id), State::Purged);
    assert_eq!(lab.vault_count(), 0);
    assert!(engine.restore(id, &yes(id)).is_err());
}

#[test]
fn a_file_that_comes_back_after_purge_is_flagged_again() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    engine.purge(id, &yes(id)).unwrap();
    fs::write(&p, b"x").unwrap();
    assert_eq!(lab.flag(&p, sha256_file(&p).unwrap()), id);
    assert_eq!(lab.state(id), State::Flagged);
    assert!(lab.store.get(id).unwrap().selected);
}

#[test]
fn a_swapped_vault_copy_is_not_purged() {
    let lab = Lab::new();
    let (_, id) = lab.file("a", b"x");
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    let sealed = lab.store.get(id).unwrap().vault_path.unwrap();
    fs::write(&sealed, b"something else").unwrap();
    assert!(matches!(
        engine.purge(id, &yes(id)),
        Err(Error::CorruptVault(_))
    ));
    assert!(sealed.exists());
    assert_eq!(lab.state(id), State::Quarantined);
}

struct DeadLog;

impl AuditLog for DeadLog {
    fn append(&self, _: &AuditEvent) -> io::Result<()> {
        Err(io::Error::other("disk full"))
    }
}

#[test]
fn no_log_no_action() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = Engine::new(
        &lab.store,
        lab.root().join("vault"),
        Protection::none(),
        &DeadLog,
    )
    .unwrap();
    assert!(engine.quarantine(id, &yes(id)).is_err());
    assert!(p.exists());
    assert_eq!(lab.vault_count(), 0);
}

#[test]
fn a_tampered_database_cannot_make_purge_delete_other_files() {
    let lab = Lab::new();
    let (_, id) = lab.file("a", b"x");
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    let victim = lab.root().join("victim");
    fs::write(&victim, b"v").unwrap();
    let conn = rusqlite::Connection::open(lab.root().join("g.db")).unwrap();
    conn.execute("UPDATE remediation SET vault_raw = ?1", [raw(&victim)])
        .unwrap();
    assert!(matches!(
        engine.purge(id, &yes(id)),
        Err(Error::CorruptVault(_))
    ));
    assert!(victim.exists());
}

#[cfg(unix)]
fn raw(p: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    p.as_os_str().as_bytes().to_vec()
}

#[cfg(windows)]
fn raw(p: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect()
}

impl Lab {
    /// The name a file has while the engine is moving it.
    fn staged(&self, name: &str, id: i64) -> PathBuf {
        self.root().join(format!(".{name}.glorfindel-{id}"))
    }
}

/// Fake a crash by writing the half-finished row the engine would leave.
fn crash(lab: &Lab, id: i64, staged: &Path, sealed: &Path) {
    // The engine records real locations, without links or short names.
    let real = |p: &Path| {
        let parent = p.parent().unwrap().canonicalize().unwrap();
        parent.join(p.file_name().unwrap())
    };
    let (staged, sealed) = (&real(staged), &real(sealed));
    let conn = rusqlite::Connection::open(lab.root().join("g.db")).unwrap();
    conn.execute(
        "UPDATE remediation SET state = 'in_progress', staged_raw = ?1, vault_raw = ?2 WHERE id = ?3",
        rusqlite::params![raw(staged), raw(sealed), id],
    )
    .unwrap();
}

#[test]
fn recover_undoes_a_move_that_stopped_before_removal() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine();
    let (staged, sealed) = (lab.staged("a", id), lab.root().join("vault/partial"));
    fs::rename(&p, &staged).unwrap();
    fs::write(&sealed, b"half").unwrap();
    crash(&lab, id, &staged, &sealed);
    assert_eq!(engine.recover().unwrap(), [id]);
    assert_eq!(fs::read(&p).unwrap(), b"x");
    assert!(!sealed.exists());
    assert_eq!(lab.state(id), State::Flagged);
}

#[test]
fn recover_completes_a_move_that_already_removed_the_original() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine();
    let sealed = lab.root().join("vault/done");
    fs::remove_file(&p).unwrap();
    fs::write(&sealed, b"whole").unwrap();
    crash(&lab, id, &lab.staged("a", id), &sealed);
    engine.recover().unwrap();
    assert_eq!(lab.state(id), State::Quarantined);
}

#[test]
fn recover_resets_a_move_that_never_started_and_ignores_the_rest() {
    let lab = Lab::new();
    let (_, id) = lab.file("a", b"x");
    let engine = lab.engine();
    assert!(engine.recover().unwrap().is_empty());
    crash(&lab, id, &lab.staged("a", id), &lab.root().join("vault/no"));
    engine.recover().unwrap();
    assert_eq!(lab.state(id), State::Flagged);
}

#[cfg(unix)]
#[test]
fn restore_keeps_permissions_and_time_but_drops_setuid() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new();
    let (p, id) = lab.file("run.sh", b"#!/bin/sh\n");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o4750)).unwrap();
    let before = fs::metadata(&p).unwrap().modified().unwrap();
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    engine.restore(id, &yes(id)).unwrap();
    let after = fs::metadata(&p).unwrap();
    assert_eq!(after.permissions().mode() & 0o7777, 0o750);
    assert_eq!(after.modified().unwrap(), before);
}

#[test]
fn a_read_only_file_can_be_quarantined_restored_and_purged() {
    let lab = Lab::new();
    let (p, id) = lab.file("ro", b"x");
    let mut perms = fs::metadata(&p).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&p, perms).unwrap();
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    engine.restore(id, &yes(id)).unwrap();
    assert!(fs::metadata(&p).unwrap().permissions().readonly());
    let second = lab.root().join("ro2");
    fs::copy(&p, &second).unwrap();
    let other = lab.flag(&second, sha256_file(&second).unwrap());
    engine.quarantine(other, &yes(other)).unwrap();
    engine.purge(other, &yes(other)).unwrap();
    assert_eq!(lab.vault_count(), 0);
}

#[test]
fn an_occupied_temporary_name_stops_the_move() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let squatter = lab.root().join(format!(".a.glorfindel-{id}"));
    fs::write(&squatter, b"mine").unwrap();
    let err = lab.engine().quarantine(id, &yes(id)).unwrap_err();
    assert!(matches!(err, Error::WouldOverwrite(_)), "{err}");
    assert_eq!(fs::read(squatter).unwrap(), b"mine");
    assert!(p.exists());
}

#[test]
fn quarantining_twice_is_refused_and_logged_once() {
    let lab = Lab::new();
    let (_, id) = lab.file("a", b"x");
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    let again = engine.quarantine(id, &yes(id));
    assert!(matches!(again, Err(Error::WrongState { .. })));
    assert_eq!(lab.audit.read().unwrap().len(), 2);
}

#[test]
fn identical_files_get_separate_vault_entries() {
    let lab = Lab::new();
    let (a, x) = lab.file("a", b"same");
    let (b, y) = lab.file("b", b"same");
    let engine = lab.engine();
    let ok = Confirmation::by_user([x, y]);
    for (_, result) in engine.quarantine_selected(&ok).unwrap() {
        result.unwrap();
    }
    assert_eq!(lab.vault_count(), 2);
    engine.restore(y, &ok).unwrap();
    assert!(!a.exists() && b.exists());
}

#[test]
fn failures_are_written_to_the_log_with_the_reason() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    fs::write(&p, b"changed").unwrap();
    assert!(lab.engine().quarantine(id, &yes(id)).is_err());
    let events = lab.audit.read().unwrap();
    let last = events.last().unwrap();
    assert_eq!(last.action, Action::Failed);
    assert_eq!(last.source, "test");
    assert!(last.detail.contains("changed"), "{}", last.detail);
}

#[test]
fn ticking_a_restored_file_allows_quarantine_again() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    engine.restore(id, &yes(id)).unwrap();
    lab.store.set_selected(id, true).unwrap();
    engine.quarantine(id, &yes(id)).unwrap();
    assert!(!p.exists());
}

#[test]
fn an_old_vault_entry_is_never_reused_or_deleted() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine();
    let digest = sha256_file(&p).unwrap();
    let old = lab.root().join(format!("vault/{id}-{digest}.quarantine"));
    fs::write(&old, b"older copy").unwrap();
    let err = engine.quarantine(id, &yes(id)).unwrap_err();
    assert!(matches!(err, Error::WouldOverwrite(_)), "{err}");
    assert_eq!(fs::read(old).unwrap(), b"older copy");
    assert!(p.exists());
}

#[test]
fn restore_will_not_write_into_a_protected_folder() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    lab.engine().quarantine(id, &yes(id)).unwrap();
    let guarded = Engine::new(
        &lab.store,
        lab.root().join("vault"),
        Protection::none().and(&p),
        &lab.audit,
    )
    .unwrap();
    let refused = guarded.restore(id, &yes(id));
    assert!(matches!(refused, Err(Error::Protected(_))));
    assert!(!p.exists());
}

#[test]
fn recover_skips_a_blocked_item_and_repairs_the_others() {
    let lab = Lab::new();
    let (a, x) = lab.file("a", b"1");
    let (b, y) = lab.file("b", b"2");
    let engine = lab.engine();
    let (sa, sb) = (lab.staged("a", x), lab.staged("b", y));
    fs::rename(&a, &sa).unwrap();
    fs::rename(&b, &sb).unwrap();
    fs::write(&a, b"someone new").unwrap();
    crash(&lab, x, &sa, &lab.root().join("vault/a"));
    crash(&lab, y, &sb, &lab.root().join("vault/b"));
    assert_eq!(engine.recover().unwrap(), [y]);
    assert_eq!(lab.state(x), State::InProgress);
    assert_eq!(fs::read(&sa).unwrap(), b"1");
    assert_eq!(fs::read(&a).unwrap(), b"someone new");
    assert_eq!(fs::read(&b).unwrap(), b"2");
}

/// The database lies in a folder that other programs can write to.
#[test]
fn recover_never_follows_an_edited_row_to_other_files() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine();
    let (other, victim) = (lab.root().join("other"), lab.root().join("victim"));
    fs::write(&other, b"other").unwrap();
    fs::write(&victim, b"victim").unwrap();
    let good = (lab.staged("a", id), lab.root().join("vault/a"));
    fs::rename(&p, &good.0).unwrap();
    for (staged, sealed) in [(&other, &good.1), (&good.0, &victim)] {
        crash(&lab, id, staged, sealed);
        assert!(engine.recover().unwrap().is_empty());
        assert_eq!(fs::read(&other).unwrap(), b"other");
        assert_eq!(fs::read(&victim).unwrap(), b"victim");
        assert!(!p.exists());
    }
}

#[test]
fn a_restore_that_was_cut_short_can_be_repeated() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine();
    engine.quarantine(id, &yes(id)).unwrap();
    // Cut short while writing.
    let temp = lab.root().join(format!(".glorfindel-restore-{id}"));
    fs::write(&temp, b"half").unwrap();
    engine.restore(id, &yes(id)).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"x");
    assert!(!temp.exists());

    // Cut short after the file was back, before that was written down.
    lab.store.set_selected(id, true).unwrap();
    engine.quarantine(id, &yes(id)).unwrap();
    fs::write(&p, b"x").unwrap();
    engine.restore(id, &yes(id)).unwrap();
    assert_eq!(lab.state(id), State::Restored);
    assert_eq!(fs::read_dir(lab.root().join("vault")).unwrap().count(), 0);
}

struct Answer(Option<bool>);

impl TrustCheck for Answer {
    fn is_os_file(&self, _: &Path) -> io::Result<bool> {
        self.0.ok_or_else(|| io::Error::other("tool missing"))
    }
}

#[test]
fn signed_system_files_are_refused_wherever_they_are() {
    let lab = Lab::new();
    let (p, id) = lab.file("cmd.exe", b"x");
    let engine = lab.engine().with_trust(Answer(Some(true)));
    let err = engine.quarantine(id, &yes(id)).unwrap_err();
    assert!(matches!(err, Error::OsSigned(_)), "{err}");
    assert!(p.exists());
    assert_eq!(lab.state(id), State::Flagged);
    assert!(lab.store.get(id).unwrap().last_error.is_some());
    assert_eq!(
        lab.audit.read().unwrap().last().unwrap().action,
        Action::Failed
    );
}

#[test]
fn an_unanswered_signature_check_leaves_the_file_alone() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine().with_trust(Answer(None));
    let err = engine.quarantine(id, &yes(id)).unwrap_err();
    assert!(matches!(err, Error::SignatureUnknown(_)), "{err}");
    assert!(p.exists());
    assert_eq!(lab.vault_count(), 0);
}

#[test]
fn unsigned_files_are_quarantined_as_before() {
    let lab = Lab::new();
    let (p, id) = lab.file("a", b"x");
    let engine = lab.engine().with_trust(Answer(Some(false)));
    engine.quarantine(id, &yes(id)).unwrap();
    assert!(!p.exists());
}
