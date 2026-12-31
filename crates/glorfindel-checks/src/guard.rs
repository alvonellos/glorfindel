//! Installs Malwarebytes Browser Guard by browser policy, and takes it out again.
//!
//! 2026-12-31 (Claude, for alvonellos). This is a remediation step, so:
//! * [`plan`] only describes; nothing changes until [`apply`] is called.
//! * The journal records just the names of the targets this tool added. [`undo`]
//!   recomputes what to remove from the plan, so an edited journal can never make
//!   an administrator process write arbitrary content to an arbitrary path.
//! * A setting that somebody else already made is never overwritten.
use crate::collect::{Os, Roots};
use crate::runner::CommandRunner;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Chrome Web Store id (also used by Brave).
pub const CHROME_ID: &str = "ihcjicgdanjaechkgeegckofjjedodee";
/// Microsoft Edge Add-ons id.
pub const EDGE_ID: &str = "bojobppfploabceghnmlahpoonbcbacn";
/// Firefox add-on id.
pub const FIREFOX_ID: &str = "{242af0bb-db11-4734-b7a0-61cb8a9b20fb}";
const FIREFOX_URL: &str =
    "https://addons.mozilla.org/firefox/downloads/latest/malwarebytes/latest.xpi";
const CHROME_UPDATE: &str = "https://clients2.google.com/service/update2/crx";
const EDGE_UPDATE: &str = "https://edge.microsoft.com/extensionwebstorebase/v1/crx";

/// How one browser is told to install the extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
    /// A numbered value in a Windows policy list.
    Registry {
        /// Full key, always under `HKLM\SOFTWARE\Policies`.
        key: String,
        /// Value data.
        data: String,
    },
    /// A file that belongs entirely to this tool.
    OwnFile {
        /// Where it goes.
        path: PathBuf,
        /// Exact contents.
        content: String,
    },
    /// An entry merged into Firefox's single `policies.json`.
    FirefoxPolicy {
        /// The shared file.
        path: PathBuf,
    },
    /// Cannot be automated.
    Manual(&'static str),
}

/// One browser on this platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Stable name, also what the journal stores.
    pub name: &'static str,
    /// What to do.
    pub method: Method,
    /// What the person will notice.
    pub note: &'static str,
}

const FORCED: &str = "installs silently; it cannot be removed inside the browser until undone";
const ASKS: &str = "the browser asks you to enable it the next time it starts";

fn registry(name: &'static str, vendor: &str, id: &str, update: &str) -> Target {
    Target {
        name,
        method: Method::Registry {
            key: format!(r"HKLM\SOFTWARE\Policies\{vendor}\ExtensionInstallForcelist"),
            data: format!("{id};{update}"),
        },
        note: FORCED,
    }
}

fn managed(name: &'static str, dir: PathBuf, id: &str, update: &str) -> Target {
    let content = json!({ "ExtensionInstallForcelist": [format!("{id};{update}")] });
    Target {
        name,
        method: Method::OwnFile {
            path: dir.join("glorfindel-browser-guard.json"),
            content: format!("{content:#}\n"),
        },
        note: FORCED,
    }
}

fn external(name: &'static str, dir: PathBuf, id: &str, update: &str) -> Target {
    let content = json!({ "external_update_url": update });
    Target {
        name,
        method: Method::OwnFile {
            path: dir.join("External Extensions").join(format!("{id}.json")),
            content: format!("{content:#}\n"),
        },
        note: ASKS,
    }
}

fn manual(name: &'static str, how: &'static str) -> Target {
    Target {
        name,
        method: Method::Manual(how),
        note: "do this by hand",
    }
}

/// What would be done on this platform. Changes nothing.
///
/// ```
/// use glorfindel_checks::collect::{Os, Roots};
/// let roots = Roots { os: Os::Linux, home: "/home/u".into(), system: "/".into() };
/// assert!(glorfindel_checks::guard::plan(&roots).iter().any(|t| t.name == "Firefox"));
/// ```
pub fn plan(roots: &Roots) -> Vec<Target> {
    let opera = manual("Opera", "install it from the Chrome Web Store in Opera");
    match roots.os {
        Os::Windows => vec![
            registry("Chrome", r"Google\Chrome", CHROME_ID, CHROME_UPDATE),
            registry("Edge", r"Microsoft\Edge", EDGE_ID, EDGE_UPDATE),
            registry("Brave", r"BraveSoftware\Brave", CHROME_ID, CHROME_UPDATE),
            Target {
                name: "Firefox",
                method: Method::Registry {
                    key: r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install".into(),
                    data: FIREFOX_URL.into(),
                },
                note: "installs at the next start; after --undo, remove it in Firefox's add-ons page",
            },
            opera,
        ],
        Os::Linux => {
            let etc = roots.system.join("etc");
            vec![
                managed(
                    "Chrome",
                    etc.join("opt/chrome/policies/managed"),
                    CHROME_ID,
                    CHROME_UPDATE,
                ),
                managed(
                    "Chromium",
                    etc.join("chromium/policies/managed"),
                    CHROME_ID,
                    CHROME_UPDATE,
                ),
                managed(
                    "Edge",
                    etc.join("opt/edge/policies/managed"),
                    EDGE_ID,
                    EDGE_UPDATE,
                ),
                managed(
                    "Brave",
                    etc.join("brave/policies/managed"),
                    CHROME_ID,
                    CHROME_UPDATE,
                ),
                Target {
                    name: "Firefox",
                    method: Method::FirefoxPolicy {
                        path: etc.join("firefox/policies/policies.json"),
                    },
                    note: FORCED,
                },
                opera,
            ]
        }
        // Without device management macOS offers only the confirm-to-enable route.
        Os::Mac => {
            let support = roots.home.join("Library/Application Support");
            vec![
                external("Chrome", support.join("Google/Chrome"), CHROME_ID, CHROME_UPDATE),
                external("Edge", support.join("Microsoft Edge"), EDGE_ID, EDGE_UPDATE),
                external("Brave", support.join("BraveSoftware/Brave-Browser"), CHROME_ID, CHROME_UPDATE),
                Target {
                    name: "Firefox",
                    method: Method::FirefoxPolicy {
                        path: roots
                            .system
                            .join("Applications/Firefox.app/Contents/Resources/distribution/policies.json"),
                    },
                    note: FORCED,
                },
                manual("Safari", "install Malwarebytes Browser Guard from the Mac App Store"),
                opera,
            ]
        }
    }
}

/// Whether applying a target changed anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// This run added it.
    Added,
    /// It was already there; left alone and not journalled.
    AlreadyThere,
    /// Needs a person.
    Manual(String),
}

/// Values of one policy key as `(name, data)`. A missing key is empty.
fn registry_values(runner: &dyn CommandRunner, key: &str) -> Result<Vec<(String, String)>, String> {
    let out = match runner.run("reg", &["query", key]) {
        Ok(out) => out,
        // reg.exe's message for a key that does not exist. In other languages the
        // message differs, and the safe outcome is an error that keeps the journal.
        Err(e) if e.contains("unable to find") => String::new(),
        Err(e) => return Err(e),
    };
    Ok(out
        .lines()
        .filter_map(|line| {
            let (name, data) = line.trim().split_once("REG_SZ")?;
            Some((name.trim().to_string(), data.trim().to_string()))
        })
        .collect())
}

/// Refuses links, so an administrator run cannot be steered into another file.
fn existing(path: &Path) -> Result<Option<String>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Ok(_) => Err(format!("{}: not a regular file", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// A linked folder could send an administrator's write somewhere else. Links
/// directly under the root (`/etc`, `/var` on macOS) belong to the system.
fn refuse_linked_folders(path: &Path) -> Result<(), String> {
    for folder in path.ancestors().skip(1) {
        if folder.components().count() > 2
            && std::fs::symlink_metadata(folder).is_ok_and(|m| m.is_symlink())
        {
            return Err(format!(
                "{} is a link; not writing through it",
                folder.display()
            ));
        }
    }
    Ok(())
}

/// Writes through a temporary file so a browser never reads half a policy.
fn write(path: &Path, content: &str) -> Result<(), String> {
    let fail = |e: std::io::Error| {
        format!(
            "{}: {e} (administrator rights may be needed)",
            path.display()
        )
    };
    refuse_linked_folders(path)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(fail)?;
    }
    let nanos = std::time::UNIX_EPOCH
        .elapsed()
        .map_or(0, |d| d.subsec_nanos());
    let temp = path.with_extension(format!("tmp-{}-{nanos}", std::process::id()));
    // `create_new` fails on anything already there, including a planted link.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(fail)?;
    std::io::Write::write_all(&mut file, content.as_bytes()).map_err(fail)?;
    drop(file);
    std::fs::rename(&temp, path).map_err(fail)
}

fn firefox_entry() -> Value {
    json!({ "installation_mode": "force_installed", "install_url": FIREFOX_URL })
}

fn parse_policies(path: &Path, text: &str) -> Result<Value, String> {
    let value: Value = serde_json::from_str(text)
        .map_err(|e| format!("{} is not valid JSON, left alone: {e}", path.display()))?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(format!("{}: unexpected shape, left alone", path.display()))
    }
}

/// Another managed file with its own forcelist would silently win or lose against ours.
fn conflicting_policy(ours: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(ours.parent()?).ok()?;
    entries.filter_map(|e| Some(e.ok()?.path())).find(|p| {
        p != ours
            && std::fs::read_to_string(p).is_ok_and(|t| t.contains("ExtensionInstallForcelist"))
    })
}

/// Whether the policy is in place already, whoever put it there. A target that
/// cannot be read counts as absent; `apply_one` then reports why.
fn present(runner: &dyn CommandRunner, target: &Target) -> bool {
    match &target.method {
        Method::Manual(_) => false,
        Method::Registry { key, data } => {
            registry_values(runner, key).is_ok_and(|values| values.iter().any(|(_, d)| d == data))
        }
        Method::OwnFile { path, content } => {
            existing(path).is_ok_and(|text| text.as_ref() == Some(content))
        }
        Method::FirefoxPolicy { path } => existing(path)
            .ok()
            .flatten()
            .and_then(|text| parse_policies(path, &text).ok())
            .is_some_and(|root| {
                root.pointer("/policies/ExtensionSettings")
                    .and_then(|s| s.get(FIREFOX_ID))
                    .is_some()
            }),
    }
}

fn apply_one(runner: &dyn CommandRunner, target: &Target) -> Result<Outcome, String> {
    match &target.method {
        Method::Manual(how) => Ok(Outcome::Manual((*how).into())),
        Method::Registry { key, data } => {
            // When adding, an unreadable key is safe: `reg add` will not overwrite.
            let values = registry_values(runner, key).unwrap_or_default();
            if values.iter().any(|(_, d)| d == data) {
                return Ok(Outcome::AlreadyThere);
            }
            let free = (1..1000)
                .map(|n| n.to_string())
                .find(|n| !values.iter().any(|(name, _)| name == n))
                .ok_or("no free policy slot")?;
            // No /f: if the query above missed a value, reg refuses to replace it.
            runner.run(
                "reg",
                &["add", key, "/v", &free, "/t", "REG_SZ", "/d", data],
            )?;
            Ok(Outcome::Added)
        }
        Method::OwnFile { path, content } => {
            match existing(path)? {
                Some(current) if &current == content => return Ok(Outcome::AlreadyThere),
                Some(_) => {
                    return Err(format!(
                        "{} exists with other content, left alone",
                        path.display()
                    ));
                }
                None => {}
            }
            if path.parent().is_some_and(|d| d.ends_with("managed"))
                && let Some(other) = conflicting_policy(path)
            {
                return Ok(Outcome::Manual(format!(
                    "{} already sets a forced extension list; add Browser Guard there",
                    other.display()
                )));
            }
            write(path, content)?;
            Ok(Outcome::Added)
        }
        Method::FirefoxPolicy { path } => {
            let mut root = match existing(path)? {
                Some(text) => parse_policies(path, &text)?,
                None => json!({}),
            };
            let settings = root
                .as_object_mut()
                .and_then(|r| {
                    r.entry("policies")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                })
                .and_then(|p| {
                    p.entry("ExtensionSettings")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                })
                .ok_or_else(|| format!("{}: unexpected shape, left alone", path.display()))?;
            if settings.contains_key(FIREFOX_ID) {
                return Ok(Outcome::AlreadyThere);
            }
            settings.insert(FIREFOX_ID.into(), firefox_entry());
            write(path, &format!("{root:#}\n"))?;
            Ok(Outcome::Added)
        }
    }
}

fn undo_one(runner: &dyn CommandRunner, target: &Target) -> Result<(), String> {
    match &target.method {
        Method::Manual(_) => Ok(()),
        Method::Registry { key, data } => {
            for (name, value) in registry_values(runner, key)? {
                if &value == data {
                    runner.run("reg", &["delete", key, "/v", &name, "/f"])?;
                }
            }
            Ok(())
        }
        Method::OwnFile { path, content } => match existing(path)? {
            Some(current) if &current == content => {
                std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))
            }
            Some(_) => Err(format!(
                "{} was changed by someone else, left alone",
                path.display()
            )),
            None => Ok(()),
        },
        Method::FirefoxPolicy { path } => {
            let Some(text) = existing(path)? else {
                return Ok(());
            };
            let mut root = parse_policies(path, &text)?;
            if let Some(settings) = root
                .pointer_mut("/policies/ExtensionSettings")
                .and_then(Value::as_object_mut)
            {
                match settings.get(FIREFOX_ID) {
                    Some(current) if *current == firefox_entry() => {
                        settings.remove(FIREFOX_ID);
                    }
                    Some(_) => {
                        return Err(format!(
                            "{}: entry was changed by someone else, left alone",
                            path.display()
                        ));
                    }
                    None => return Ok(()),
                }
            }
            write(path, &format!("{root:#}\n"))
        }
    }
}

/// Where a target writes, so that undo run as another user notices.
fn location(target: &Target) -> String {
    match &target.method {
        Method::Registry { key, .. } => key.clone(),
        Method::OwnFile { path, .. } | Method::FirefoxPolicy { path } => path.display().to_string(),
        Method::Manual(_) => String::new(),
    }
}

/// Target name to location.
type Journal = BTreeMap<String, String>;

fn load(journal: &Path) -> Journal {
    std::fs::read_to_string(journal)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(name, place)| (name.to_string(), place.to_string()))
        .collect()
}

fn save(journal: &Path, added: &Journal) -> Result<(), String> {
    if added.is_empty() {
        let _ = std::fs::remove_file(journal);
        return Ok(());
    }
    let text: String = added.iter().map(|(n, p)| format!("{n}\t{p}\n")).collect();
    write(journal, &text)
}
/// Result for one browser.
pub type Report = Vec<(&'static str, Result<Outcome, String>)>;

/// Carries out the plan. The journal is updated before each change, so an
/// interrupted run can still be undone. Fails before changing anything if the
/// journal cannot be written.
pub fn apply(
    runner: &dyn CommandRunner,
    targets: &[Target],
    journal: &Path,
) -> Result<Report, String> {
    let mut added = load(journal);
    let mut report = Vec::new();
    for target in targets {
        let fresh = !added.contains_key(target.name);
        // Looked at before the journal is written. Otherwise a crash in between
        // would leave somebody else's policy recorded as ours, for undo to delete.
        if fresh && present(runner, target) {
            report.push((target.name, Ok(Outcome::AlreadyThere)));
            continue;
        }
        if fresh {
            added.insert(target.name.into(), location(target));
        }
        save(journal, &added)?;
        let outcome = apply_one(runner, target);
        if fresh && outcome != Ok(Outcome::Added) {
            added.remove(target.name);
            save(journal, &added)?;
        }
        report.push((target.name, outcome));
    }
    Ok(report)
}

/// Removes what the journal says this tool added. Entries that fail stay journalled.
pub fn undo(
    runner: &dyn CommandRunner,
    targets: &[Target],
    journal: &Path,
) -> Result<Vec<String>, String> {
    let mut added = load(journal);
    let mut lines = Vec::new();
    for target in targets {
        if let Some(place) = added.get(target.name) {
            if *place != location(target) {
                lines.push(format!(
                    "{}: was added at {place}; run --undo as the user who applied it",
                    target.name
                ));
                continue;
            }
            match undo_one(runner, target) {
                Ok(()) => {
                    added.remove(target.name);
                    lines.push(format!("{}: removed", target.name));
                }
                Err(e) => lines.push(format!("{}: {e}", target.name)),
            }
        }
    }
    save(journal, &added)?;
    Ok(lines)
}
