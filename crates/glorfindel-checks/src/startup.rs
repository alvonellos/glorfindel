//! Startup items and scheduled tasks (goal item 9).
//! 2026-12-31 (Claude): every platform's source is reduced to [`Entry`] and graded
//! by one rule set, so Windows, Linux and macOS are judged alike.
use crate::report::{Finding, Severity};
use serde_json::Value;

/// Something that runs without being asked.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    /// Where it was found (`Run key`, `scheduled task`, `LaunchAgent`, ...).
    pub source: String,
    /// Its name.
    pub name: String,
    /// The command line it runs.
    pub command: String,
}

impl Entry {
    fn new(source: &str, name: &str, command: &str) -> Self {
        Entry {
            source: source.into(),
            name: name.into(),
            command: command.into(),
        }
    }
}

/// Reasons a command line looks like malware or living-off-the-land abuse.
///
/// ```
/// use glorfindel_checks::startup::suspicions;
/// assert!(suspicions(r"powershell -w hidden -enc SQBFAFgA").len() >= 2);
/// assert!(suspicions(r#""C:\Program Files\App\app.exe""#).is_empty());
/// ```
pub fn suspicions(command: &str) -> Vec<&'static str> {
    let c = command.to_ascii_lowercase().replace('/', "\\");
    let urls = command.to_ascii_lowercase();
    let words: Vec<&str> = c.split_whitespace().collect();
    let mut why = Vec::new();
    let mut flag = |hit: bool, reason: &'static str| {
        if hit {
            why.push(reason);
        }
    };
    let shell = c.contains("powershell") || c.contains("pwsh");
    flag(
        // PowerShell accepts any prefix of -EncodedCommand, plus the -ec alias.
        shell
            && words.iter().any(|w| {
                let flag = w.trim_start_matches(['-', '\\']);
                flag.len() < w.len()
                    && !flag.is_empty()
                    && ("encodedcommand".starts_with(flag) || flag == "ec")
            }),
        "encoded PowerShell",
    );
    flag(
        // `-w h`, `-win hidden` and `-WindowStyle 1` all hide the window.
        shell
            && words.windows(2).any(|w| {
                let name = w[0].trim_start_matches(['-', '\\']);
                !name.is_empty()
                    && name.len() < w[0].len()
                    && "windowstyle".starts_with(name)
                    && (w[1].starts_with('h') || w[1] == "1")
            }),
        "hidden window",
    );
    flag(
        urls.contains("http://") || urls.contains("https://") || c.contains("downloadstring"),
        "fetches from the network",
    );
    flag(
        [
            "mshta",
            "regsvr32",
            "certutil",
            "bitsadmin",
            "wscript",
            "cscript",
        ]
        .iter()
        .any(|b| c.contains(b)),
        "script host or downloader",
    );
    flag(
        c.contains("| sh") || c.contains("|sh") || c.contains("| bash"),
        "pipes into a shell",
    );
    flag(
        [
            "\\appdata\\local\\temp\\",
            "\\windows\\temp\\",
            "%temp%",
            "%tmp%",
            "\\downloads\\",
            "\\users\\public\\",
            "\\tmp\\",
            "\\dev\\shm\\",
        ]
        .iter()
        .any(|d| c.contains(d)),
        "runs from a temporary or download folder",
    );
    // Plenty of real programs live in AppData; scripts and DLLs launched from there are rarer.
    flag(
        [
            "\\appdata\\",
            "%appdata%",
            "%localappdata%",
            "\\programdata\\",
            "%programdata%",
        ]
        .iter()
        .any(|d| c.contains(d))
            && [
                ".dll", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".scr",
            ]
            .iter()
            .any(|x| c.contains(x)),
        "script or library in a user-writable folder",
    );
    why
}

/// Some places are only ever used by one legitimate value, or by none.
fn misplaced(entry: &Entry) -> Option<&'static str> {
    let c = entry.command.to_ascii_lowercase();
    let c = c.trim().trim_end_matches(',');
    match entry.source.as_str() {
        "IFEO debugger" => Some("replaces a program when it starts"),
        "WMI consumer" => Some("runs from a hidden WMI subscription"),
        "Winlogon" => {
            let normal = match entry.name.as_str() {
                "Shell" => c == "explorer.exe",
                _ => c == r"c:\windows\system32\userinit.exe" || c == "userinit.exe",
            };
            (!normal).then_some("changes what runs at sign-in")
        }
        _ => None,
    }
}

/// Turns entries into findings. Two or more reasons, or an encoded command, is a warning.
pub fn judge(entries: &[Entry]) -> Vec<Finding> {
    entries
        .iter()
        .map(|e| {
            let mut why = suspicions(&e.command);
            let odd = misplaced(e);
            why.extend(odd);
            let subject = format!("{}: {}", e.source, e.name);
            if why.is_empty() {
                return Finding::new("startup", Severity::Info, &subject, &e.command);
            }
            let severity = if odd.is_some() || why.len() > 1 || why.contains(&"encoded PowerShell")
            {
                Severity::Warn
            } else {
                Severity::Review
            };
            let detail = format!("{}; command: {}", why.join(", "), e.command);
            Finding::new("startup", severity, &subject, &detail)
                .action("Check what this is; disable it if you do not recognise it")
        })
        .collect()
}

/// PowerShell's `ConvertTo-Json` emits a bare object for one result and nothing
/// for none, so both are normalised to a list here.
pub(crate) fn rows(json: &str) -> Result<Vec<Value>, String> {
    let json = json.trim_start_matches('\u{feff}').trim();
    if json.is_empty() {
        return Ok(Vec::new());
    }
    match serde_json::from_str(json).map_err(|e| e.to_string())? {
        Value::Array(list) => Ok(list),
        Value::Null => Ok(Vec::new()),
        one => Ok(vec![one]),
    }
}

pub(crate) fn field(row: &Value, name: &str) -> String {
    match row.get(name) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

/// Parses the JSON from the Windows startup/task queries (`source`, `name`, `command`).
pub fn windows_json(json: &str) -> Result<Vec<Entry>, String> {
    Ok(rows(json)?
        .iter()
        .map(|r| Entry::new(&field(r, "source"), &field(r, "name"), &field(r, "command")))
        .collect())
}

/// Jobs from a crontab. `system` crontabs carry a user column before the command.
pub fn crontab(name: &str, text: &str, system: bool) -> Vec<Entry> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            // Environment assignments such as PATH=/usr/bin are not jobs.
            if words[0].contains('=') {
                return None;
            }
            let schedule = if words[0].starts_with('@') { 1 } else { 5 };
            let skip = schedule + usize::from(system);
            (words.len() > skip).then(|| Entry::new("cron", name, &words[skip..].join(" ")))
        })
        .collect()
}

/// `ExecStart=` lines of a systemd unit, or `Exec=` of an XDG autostart file.
pub fn unit_file(source: &str, name: &str, text: &str) -> Vec<Entry> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix("ExecStart=")
                .or_else(|| l.strip_prefix("Exec="))
        })
        .filter(|cmd| !cmd.is_empty())
        .map(|cmd| Entry::new(source, name, cmd))
        .collect()
}

/// A macOS LaunchAgent or LaunchDaemon property list, XML or binary.
pub fn launch_plist(source: &str, name: &str, bytes: &[u8]) -> Result<Option<Entry>, String> {
    let value = plist::Value::from_reader(std::io::Cursor::new(bytes))
        .map_err(|e| format!("{name}: {e}"))?;
    let Some(dict) = value.as_dictionary() else {
        return Err(format!("{name}: not a property list dictionary"));
    };
    let mut command: Vec<&str> = dict
        .get("ProgramArguments")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_string())
        .collect();
    // `Program` is what actually executes when both keys are present.
    if let Some(program) = dict.get("Program").and_then(|v| v.as_string()) {
        if command.is_empty() {
            command.push(program);
        } else {
            command[0] = program;
        }
    }
    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .unwrap_or(name);
    Ok((!command.is_empty()).then(|| Entry::new(source, label, &command.join(" "))))
}
