//! Remote access tools. 2026-12-31 (Claude, for alvonellos): many are installed on
//! purpose, so this reports what it saw and never removes anything.
use crate::report::{Finding, Severity};
use std::collections::BTreeMap;

/// Product and the names it goes by. A trailing `*` matches a word prefix;
/// otherwise a whole word must match, and a signature with spaces matches a phrase.
const TOOLS: &[(&str, &[&str])] = &[
    ("AnyDesk", &["anydesk*"]),
    ("TeamViewer", &["teamviewer*", "tv_w32", "tv_x64"]),
    (
        "ScreenConnect / ConnectWise",
        &["screenconnect*", "connectwise*"],
    ),
    (
        "Splashtop",
        &["splashtop*", "srserver", "srservice", "srmanager"],
    ),
    (
        "LogMeIn / GoTo",
        &["logmein*", "gotoassist*", "g2a*", "gotoresolve*"],
    ),
    ("RemotePC", &["remotepc*"]),
    ("RustDesk", &["rustdesk*"]),
    ("DWAgent", &["dwagent*", "dwservice*"]),
    ("Atera", &["atera*"]),
    ("SimpleHelp", &["simplehelp*", "simpleservice"]),
    ("MeshCentral", &["meshagent*", "meshcentral*"]),
    ("Radmin", &["radmin*", "rserver3"]),
    (
        "VNC",
        &[
            "ultravnc*",
            "tightvnc*",
            "tigervnc*",
            "realvnc*",
            "winvnc*",
            "tvnserver",
            "vncserver*",
            "x11vnc",
            "uvnc*",
        ],
    ),
    (
        "Chrome Remote Desktop",
        &["remoting_host", "chrome remote desktop"],
    ),
    ("Action1", &["action1*"]),
    ("NinjaOne", &["ninjarmm*", "ninjaone*"]),
    ("Syncro", &["syncro", "syncromsp*"]),
    ("Kaseya", &["kaseya*", "agentmon"]),
    ("Zoho Assist", &["zohoassist*", "zoho assist", "za_connect"]),
    ("Supremo", &["supremo*"]),
    ("ToDesk", &["todesk*"]),
    ("AweSun", &["awesun*"]),
    ("Parsec", &["parsec", "parsecd"]),
    ("NetSupport", &["netsupport*", "client32"]),
    ("Quick Assist", &["quickassist"]),
];

/// The executable part of a command line, so that an address passed as an
/// argument (`chrome.exe https://teamviewer.com`) is not a match.
///
/// ```
/// use glorfindel_checks::remote::program_of;
/// assert_eq!(program_of(r#""C:\a b\x.exe" -v"#), r"C:\a b\x.exe");
/// assert_eq!(program_of(r"C:\a b\x.exe /s"), r"C:\a b\x.exe");
/// assert_eq!(program_of("/usr/bin/x --y"), "/usr/bin/x");
/// ```
pub fn program_of(command: &str) -> &str {
    let command = command.trim();
    if let Some(rest) = command.strip_prefix('"') {
        return rest.split('"').next().unwrap_or(rest);
    }
    // ASCII lower-casing keeps byte offsets, so the index is valid in the original.
    if let Some(end) = command.to_ascii_lowercase().find(".exe") {
        return &command[..end + 4];
    }
    command.split_whitespace().next().unwrap_or("")
}

fn words(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(String::from)
        .collect()
}

/// Which product a name or path belongs to, if any.
///
/// ```
/// use glorfindel_checks::remote::identify;
/// assert_eq!(identify("TeamViewer_Service"), Some("TeamViewer"));
/// assert_eq!(identify("Syncrosoft License Control"), None);
/// ```
pub fn identify(text: &str) -> Option<&'static str> {
    let words = words(text);
    let phrase = format!(" {} ", words.join(" "));
    TOOLS.iter().find_map(|(tool, signatures)| {
        let hit = signatures.iter().any(|s| {
            if s.contains(' ') {
                phrase.contains(&format!(" {s} "))
            } else if let Some(prefix) = s.strip_suffix('*') {
                words.iter().any(|w| w.starts_with(prefix))
            } else {
                words.iter().any(|w| w == s)
            }
        });
        hit.then_some(*tool)
    })
}

/// Something seen on the machine: where (`running`, `installed`, ...) and what.
pub type Sighting = (String, String);

/// One finding per product, listing every place it was seen.
pub fn judge(sightings: &[Sighting]) -> Vec<Finding> {
    let mut seen: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (place, text) in sightings {
        if let Some(tool) = identify(text) {
            let line = format!("{place}: {text}");
            let list = seen.entry(tool).or_default();
            if !list.contains(&line) {
                list.push(line);
            }
        }
    }
    seen.into_iter()
        .map(|(tool, places)| {
            Finding::new("remote access", Severity::Review, tool, &places.join("; "))
                .action("Keep it if you or someone you trust installed it; otherwise uninstall it")
        })
        .collect()
}
