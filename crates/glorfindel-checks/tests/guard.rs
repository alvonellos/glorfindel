//! Browser Guard install and removal against fake machines. 2026-12-31 (Claude).
mod common;
use common::{Fake, scratch};
use glorfindel_checks::collect::{Os, Roots};
use glorfindel_checks::guard::*;
use serde_json::Value;

fn roots(os: Os, name: &str) -> (Roots, std::path::PathBuf) {
    let base = scratch(name);
    let roots = Roots {
        os,
        home: base.join("home"),
        system: base.join("sys"),
    };
    (roots, base.join("journal"))
}

fn path_of<'a>(plan: &'a [Target], name: &str) -> &'a std::path::Path {
    match &plan.iter().find(|t| t.name == name).unwrap().method {
        Method::OwnFile { path, .. } | Method::FirefoxPolicy { path } => path,
        other => panic!("{other:?}"),
    }
}

fn json(path: &std::path::Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn planning_changes_nothing() {
    for os in [Os::Windows, Os::Linux, Os::Mac] {
        let (r, journal) = roots(os, "plan");
        assert!(!plan(&r).is_empty());
        assert!(!r.system.exists() && !r.home.exists() && !journal.exists());
    }
}

#[test]
fn linux_apply_then_undo_leaves_no_trace() {
    let (r, journal) = roots(Os::Linux, "linux-guard");
    let targets = plan(&r);
    let fake = Fake::default();
    let report = apply(&fake, &targets, &journal).unwrap();
    assert!(
        report
            .iter()
            .filter(|(_, o)| *o == Ok(Outcome::Added))
            .count()
            == 5,
        "{report:?}"
    );
    let chrome = json(path_of(&targets, "Chrome"));
    assert!(
        chrome["ExtensionInstallForcelist"][0]
            .as_str()
            .unwrap()
            .starts_with(CHROME_ID)
    );
    let firefox = json(path_of(&targets, "Firefox"));
    assert_eq!(
        firefox["policies"]["ExtensionSettings"][FIREFOX_ID]["installation_mode"],
        "force_installed"
    );
    assert_eq!(undo(&fake, &targets, &journal).unwrap().len(), 5);
    assert!(!path_of(&targets, "Chrome").exists());
    assert_eq!(
        json(path_of(&targets, "Firefox"))["policies"]["ExtensionSettings"],
        serde_json::json!({})
    );
    assert!(!journal.exists());
    assert!(fake.calls.borrow().is_empty(), "files only; no commands");
}

#[test]
fn applying_twice_is_harmless_and_undo_still_works() {
    let (r, journal) = roots(Os::Linux, "twice");
    let targets = plan(&r);
    apply(&Fake::default(), &targets, &journal).unwrap();
    let again = apply(&Fake::default(), &targets, &journal).unwrap();
    assert!(
        again.iter().all(|(_, o)| *o != Ok(Outcome::Added)),
        "{again:?}"
    );
    assert_eq!(undo(&Fake::default(), &targets, &journal).unwrap().len(), 5);
}

#[test]
fn other_firefox_policies_survive_and_a_broken_file_is_left_alone() {
    let (r, journal) = roots(Os::Linux, "ff");
    let targets = plan(&r);
    let path = path_of(&targets, "Firefox");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, r#"{"policies":{"DisableTelemetry":true}}"#).unwrap();
    apply(&Fake::default(), &targets, &journal).unwrap();
    assert_eq!(json(path)["policies"]["DisableTelemetry"], true);
    undo(&Fake::default(), &targets, &journal).unwrap();
    assert_eq!(json(path)["policies"]["DisableTelemetry"], true);

    std::fs::write(path, "not json").unwrap();
    let report = apply(&Fake::default(), &targets, &journal).unwrap();
    assert!(report.iter().any(|(n, o)| *n == "Firefox" && o.is_err()));
    assert_eq!(std::fs::read_to_string(path).unwrap(), "not json");
}

#[test]
fn a_policy_somebody_else_set_is_never_removed() {
    let (r, journal) = roots(Os::Linux, "theirs");
    let targets = plan(&r);
    apply(&Fake::default(), &targets, &journal).unwrap();
    // Same files, but this journal knows nothing: undo must do nothing.
    let other = journal.with_file_name("empty-journal");
    assert!(undo(&Fake::default(), &targets, &other).unwrap().is_empty());
    assert!(path_of(&targets, "Chrome").exists());
    // A file edited after we wrote it is kept, and stays journalled.
    std::fs::write(path_of(&targets, "Chrome"), "{}").unwrap();
    let lines = undo(&Fake::default(), &targets, &journal).unwrap();
    assert!(lines.iter().any(|l| l.contains("left alone")), "{lines:?}");
    assert_eq!(
        std::fs::read_to_string(&journal).unwrap(),
        format!("Chrome\t{}\n", path_of(&targets, "Chrome").display())
    );
}

#[test]
fn an_existing_forcelist_in_another_file_is_respected() {
    let (r, journal) = roots(Os::Linux, "conflict");
    let targets = plan(&r);
    let ours = path_of(&targets, "Chrome");
    std::fs::create_dir_all(ours.parent().unwrap()).unwrap();
    std::fs::write(
        ours.with_file_name("corp.json"),
        r#"{"ExtensionInstallForcelist":[]}"#,
    )
    .unwrap();
    let report = apply(&Fake::default(), &targets, &journal).unwrap();
    assert!(matches!(&report[0].1, Ok(Outcome::Manual(why)) if why.contains("corp.json")));
    assert!(!ours.exists());
}

#[cfg(unix)]
#[test]
fn links_are_refused() {
    let (r, journal) = roots(Os::Linux, "link");
    let targets = plan(&r);
    let path = path_of(&targets, "Firefox");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", path).unwrap();
    let report = apply(&Fake::default(), &targets, &journal).unwrap();
    assert!(report.iter().any(|(n, o)| *n == "Firefox" && o.is_err()));
}

#[test]
fn nothing_changes_if_the_journal_cannot_be_written() {
    let (r, _) = roots(Os::Linux, "nojournal");
    std::fs::create_dir_all(&r.home).unwrap();
    let blocker = r.home.join("file");
    std::fs::write(&blocker, "").unwrap();
    assert!(apply(&Fake::default(), &plan(&r), &blocker.join("journal")).is_err());
    assert!(!r.system.exists());
}

#[test]
fn mac_uses_the_ask_first_route_and_lists_safari_as_manual() {
    let (r, journal) = roots(Os::Mac, "mac-guard");
    let targets = plan(&r);
    let report = apply(&Fake::default(), &targets, &journal).unwrap();
    let chrome = path_of(&targets, "Chrome");
    assert!(chrome.ends_with(format!("External Extensions/{CHROME_ID}.json")));
    assert!(
        json(chrome)["external_update_url"]
            .as_str()
            .unwrap()
            .starts_with("https://")
    );
    assert!(
        report
            .iter()
            .any(|(n, o)| *n == "Safari" && matches!(o, Ok(Outcome::Manual(_))))
    );
}

#[test]
fn windows_takes_a_free_slot_and_undo_deletes_only_its_own_value() {
    let (r, journal) = roots(Os::Windows, "win-guard");
    let targets: Vec<Target> = plan(&r)
        .into_iter()
        .filter(|t| t.name == "Chrome")
        .collect();
    let taken = "HKEY_LOCAL_MACHINE\\x\r\n    1    REG_SZ    other;url\r\n";
    let fake = Fake::new(&[("reg query", Ok(taken)), ("reg add", Ok(""))]);
    apply(&fake, &targets, &journal).unwrap();
    let add = fake
        .calls
        .borrow()
        .iter()
        .find(|c| c.starts_with("reg add"))
        .unwrap()
        .clone();
    assert!(
        add.contains("/v 2 ") && add.contains(CHROME_ID) && !add.contains("/f"),
        "{add}"
    );

    let after = format!(
        "    1    REG_SZ    other;url\r\n    2    REG_SZ    {CHROME_ID};https://clients2.google.com/service/update2/crx\r\n"
    );
    let fake = Fake::new(&[("reg query", Ok(after.as_str())), ("reg delete", Ok(""))]);
    undo(&fake, &targets, &journal).unwrap();
    let deletes: Vec<String> = fake
        .calls
        .borrow()
        .iter()
        .filter(|c| c.starts_with("reg delete"))
        .cloned()
        .collect();
    assert_eq!(deletes.len(), 1);
    assert!(deletes[0].contains("/v 2 /f"));
}

#[test]
fn a_refused_registry_write_is_reported_and_not_journalled() {
    let (r, journal) = roots(Os::Windows, "win-denied");
    let fake = Fake::new(&[("reg add", Err("Access is denied"))]);
    let report = apply(&fake, &plan(&r), &journal).unwrap();
    assert!(report.iter().take(4).all(|(_, o)| o.is_err()));
    assert!(!journal.exists());
}

#[cfg(unix)]
#[test]
fn a_linked_folder_is_not_written_through() {
    let (r, journal) = roots(Os::Linux, "linkdir");
    let elsewhere = r.home.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::create_dir_all(r.system.join("etc")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, r.system.join("etc/chromium")).unwrap();
    let report = apply(&Fake::default(), &plan(&r), &journal).unwrap();
    assert!(
        report.iter().any(|(n, o)| *n == "Chromium" && o.is_err()),
        "{report:?}"
    );
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[test]
fn a_failed_registry_query_keeps_the_journal() {
    let (r, journal) = roots(Os::Windows, "query-fails");
    let targets: Vec<Target> = plan(&r)
        .into_iter()
        .filter(|t| t.name == "Chrome")
        .collect();
    apply(&Fake::new(&[("reg add", Ok(""))]), &targets, &journal).unwrap();
    let lines = undo(
        &Fake::new(&[("reg query", Err("Access is denied"))]),
        &targets,
        &journal,
    )
    .unwrap();
    assert!(lines[0].contains("denied"), "{lines:?}");
    assert!(journal.exists());
}

#[test]
fn a_changed_firefox_entry_is_kept() {
    let (r, journal) = roots(Os::Linux, "ff-changed");
    let targets = plan(&r);
    apply(&Fake::default(), &targets, &journal).unwrap();
    let path = path_of(&targets, "Firefox");
    let theirs = format!(
        r#"{{"policies":{{"ExtensionSettings":{{"{FIREFOX_ID}":{{"installation_mode":"blocked"}}}}}}}}"#
    );
    std::fs::write(path, &theirs).unwrap();
    undo(&Fake::default(), &targets, &journal).unwrap();
    assert_eq!(std::fs::read_to_string(path).unwrap(), theirs);
}

#[test]
fn undo_as_a_different_user_does_not_claim_success() {
    let (mut r, journal) = roots(Os::Mac, "other-home");
    apply(&Fake::default(), &plan(&r), &journal).unwrap();
    r.home = r.home.with_file_name("root-home");
    let lines = undo(&Fake::default(), &plan(&r), &journal).unwrap();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("as the user who applied it")),
        "{lines:?}"
    );
    assert!(journal.exists());
}

/// 2026-12-31, Claude: from the code review of pull request 3.
#[test]
fn a_policy_that_was_there_first_is_never_claimed() {
    let (r, journal) = roots(Os::Linux, "there-first");
    let targets = plan(&r);
    apply(&Fake::default(), &targets, &journal).unwrap();
    // The same policies, as if somebody else had set them: no journal.
    std::fs::remove_file(&journal).unwrap();
    let report = apply(&Fake::default(), &targets, &journal).unwrap();
    let there = |o: &Result<Outcome, String>| matches!(o, Ok(Outcome::AlreadyThere));
    assert_eq!(report.iter().filter(|(_, o)| there(o)).count(), 5);
    assert!(!journal.exists(), "nothing of it is recorded as ours");
    assert!(
        undo(&Fake::default(), &targets, &journal)
            .unwrap()
            .is_empty()
    );
    assert!(path_of(&targets, "Chrome").exists());
}
