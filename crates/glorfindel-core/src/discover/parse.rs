//! Understanding startup entries and command lines from every platform.

/// Text from UTF-8 or UTF-16, which Windows uses for task files.
fn text(bytes: &[u8]) -> String {
    let wide = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|p| unit(*p)).collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xff, 0xfe, rest @ ..] => wide(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => wide(rest, u16::from_be_bytes),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// The text between each `<tag>` and `</tag>`, with XML escapes undone.
///
/// NOTE(2026-12-31, Claude): not a full XML reader. Windows and macOS write
/// these files in a fixed shape, and a miss only delays a scan.
fn tagged(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some((_, after)) = rest.split_once(&open) {
        let Some((value, next)) = after.split_once(&close) else {
            break;
        };
        found.push(
            value
                .trim()
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&amp;", "&"),
        );
        rest = next;
    }
    found
}

/// Programs started by a Windows scheduled task.
pub fn task(bytes: &[u8]) -> Vec<String> {
    // A task's command is only the program. Quotes keep spaces in it together.
    tagged(&text(bytes), "Command")
        .into_iter()
        .map(|c| {
            if c.contains('"') {
                c
            } else {
                format!("\"{c}\"")
            }
        })
        .collect()
}

/// The program of a macOS launch agent or daemon.
pub fn launchd(bytes: &[u8]) -> Vec<String> {
    let xml = text(bytes);
    ["<key>Program</key>", "<key>ProgramArguments</key>"]
        .iter()
        .filter_map(|key| xml.split_once(key))
        .filter_map(|(_, after)| tagged(after, "string").into_iter().next())
        .map(|program| format!("\"{program}\""))
        .collect()
}

/// Commands in a systemd unit.
pub fn unit(bytes: &[u8]) -> Vec<String> {
    text(bytes)
        .lines()
        .filter_map(|line| line.trim().split_once('='))
        .filter(|(key, _)| key.trim_end().starts_with("Exec"))
        // systemd allows these marks before the program.
        .map(|(_, value)| {
            value
                .trim()
                .trim_start_matches(['-', '@', ':', '+', '!'])
                .to_owned()
        })
        .filter(|command| !command.is_empty())
        .collect()
}

/// The command of a Linux `.desktop` file.
pub fn desktop(bytes: &[u8]) -> Vec<String> {
    text(bytes)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Exec="))
        .map(str::to_owned)
        .collect()
}

/// Programs named by full path in a cron table.
pub fn cron(bytes: &[u8]) -> Vec<String> {
    text(bytes)
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.starts_with(['*', '@']) || line.starts_with(|c: char| c.is_ascii_digit())
        })
        .flat_map(|line| line.split_whitespace().filter(|word| word.starts_with('/')))
        // The schedule itself can't start with a slash, so these are programs
        // or their arguments. Both are worth a look.
        .map(str::to_owned)
        .collect()
}

/// Replace `%NAME%`, and the prefixes Windows uses for drivers and services.
pub fn expand(command: &str, env: &dyn Fn(&str) -> Option<String>) -> String {
    let root = env("SystemRoot");
    let mut command = command.trim().trim_start_matches(r"\??\").to_owned();
    if let Some(root) = &root {
        let lower = command.to_ascii_lowercase();
        if lower.starts_with(r"\systemroot\") {
            command.replace_range(..r"\systemroot".len(), root);
        } else if lower.starts_with(r"system32\") {
            command.insert_str(0, &format!(r"{root}\"));
        }
    }
    let mut out = String::new();
    let mut rest = command.as_str();
    while let Some((before, after)) = rest.split_once('%') {
        out.push_str(before);
        match after
            .split_once('%')
            .and_then(|(name, next)| Some((env(name)?, next)))
        {
            Some((value, next)) => {
                out.push_str(&value);
                rest = next;
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out + rest
}

/// The program a command line may start, most likely first.
///
/// Windows accepts paths with spaces and no quotes, and tries each possible end
/// in turn. `C:\Program Files\a.exe -x` could mean `C:\Program`, which is itself
/// a known attack, so every reading is returned.
pub fn program_candidates(command: &str) -> Vec<String> {
    let command = command.trim();
    if let Some(quoted) = command.strip_prefix('"') {
        return vec![quoted.split('"').next().unwrap_or_default().to_owned()];
    }
    let mut found = Vec::new();
    let spaces = command.match_indices(' ').map(|(at, _)| at).take(32);
    for end in spaces.chain([command.len()]) {
        let name = &command[..end];
        if name.is_empty() {
            continue;
        }
        found.push(name.to_owned());
        if cfg!(windows) && !name.contains('.') {
            found.push(format!("{name}.exe"));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduled_tasks_in_utf16() {
        let xml = "<Exec><Command>C:\\A &amp; B\\x.exe</Command><Arguments>/c</Arguments></Exec>\
                   <Exec><Command>\"%windir%\\y.exe\"</Command></Exec><Command>cut off";
        let expected = ["\"C:\\A & B\\x.exe\"", "\"%windir%\\y.exe\""];
        assert_eq!(task(xml.as_bytes()), expected);
        let mut little = vec![0xff, 0xfe];
        little.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(task(&little), expected);
        let mut big = vec![0xfe, 0xff];
        big.extend(xml.encode_utf16().flat_map(u16::to_be_bytes));
        assert_eq!(task(&big), expected);
    }

    #[test]
    fn launch_agents() {
        let plist = "<dict><key>Label</key><string>x</string><key>ProgramArguments</key>
            <array><string>/opt/my tool</string><string>--quiet</string></array></dict>";
        assert_eq!(launchd(plist.as_bytes()), ["\"/opt/my tool\""]);
        let plist = "<key>Program</key><string>/bin/a</string>";
        assert_eq!(launchd(plist.as_bytes()), ["\"/bin/a\""]);
        assert!(launchd(b"bplist00").is_empty());
    }

    #[test]
    fn units_desktop_files_and_cron() {
        let service = "[Service]\n# ExecStart=/no\nExecStartPre=-/bin/pre\n\
                       ExecStart=/bin/main --flag\nExecStop=\nUser=root\n";
        assert_eq!(unit(service.as_bytes()), ["/bin/pre", "/bin/main --flag"]);
        assert_eq!(
            desktop(b"[Desktop Entry]\nName=X\nExec=firefox %u\n"),
            ["firefox %u"]
        );
        let table = "# /not/this\nPATH=/nor/this\n*/5 * * * * root /usr/bin/job /etc/job.conf\n\
                     @reboot /opt/start\n17 * * * * root cd / && run-parts\n";
        assert_eq!(
            cron(table.as_bytes()),
            ["/usr/bin/job", "/etc/job.conf", "/opt/start", "/"]
        );
    }

    #[test]
    fn windows_variables_and_prefixes() {
        let env = |name: &str| match name.to_ascii_lowercase().as_str() {
            "systemroot" | "windir" => Some(r"C:\Windows".to_owned()),
            _ => None,
        };
        for (from, to) in [
            (r"%windir%\a.exe", r"C:\Windows\a.exe"),
            (r"\SystemRoot\System32\d.sys", r"C:\Windows\System32\d.sys"),
            (
                r"system32\drivers\d.sys",
                r"C:\Windows\system32\drivers\d.sys",
            ),
            (r"\??\C:\d.sys", r"C:\d.sys"),
            (r"%nope%\a 100% sure", r"%nope%\a 100% sure"),
        ] {
            assert_eq!(expand(from, &env), to);
        }
        assert_eq!(expand(r"\SystemRoot\x", &|_| None), r"\SystemRoot\x");
    }

    #[test]
    fn every_reading_of_an_unquoted_path_is_tried() {
        assert_eq!(
            program_candidates("\"C:\\a b\\c.exe\" -x"),
            ["C:\\a b\\c.exe"]
        );
        let readings = program_candidates("/opt/my tool.sh -x");
        let expected = ["/opt/my", "/opt/my tool.sh", "/opt/my tool.sh -x"];
        assert!(
            expected.iter().all(|e| readings.iter().any(|r| r == e)),
            "{readings:?}"
        );
        assert!(program_candidates("  ").is_empty());
        assert_eq!(program_candidates("\""), [""]);
    }
}
