//! Gathers input for the parsers on the running platform.
//! 2026-12-31 (Claude): all file access goes through [`Roots`], so a test can
//! build a fake home directory and run the whole collection against it.
use crate::report::Report;
use crate::runner::CommandRunner;
use crate::{browsers, dns, firewall, power, remote, startup};
use std::path::{Path, PathBuf};

/// Which operating system's locations to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    /// Windows 10 and 11.
    Windows,
    /// Desktop Linux.
    Linux,
    /// macOS.
    Mac,
}

impl Os {
    /// The platform this binary was built for.
    pub fn current() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::Mac
        } else {
            Os::Linux
        }
    }
}

/// Directories to inspect.
#[derive(Debug, Clone)]
pub struct Roots {
    /// Platform rules to apply.
    pub os: Os,
    /// The user's home directory.
    pub home: PathBuf,
    /// The filesystem root (`/`, or `C:\`).
    pub system: PathBuf,
}

// Each section and item has its own try/catch: one corrupt shortcut must not
// hide every other startup item. Failures come back as `error` rows.
// `-Force` is needed because `attrib +h` would otherwise hide a file from us.
const WINDOWS_STARTUP: &str = r#"$ErrorActionPreference='Stop'
$out=New-Object System.Collections.ArrayList
function Add($s,$n,$c){[void]$out.Add([pscustomobject]@{source=$s;name=[string]$n;command=[string]$c})}
function Try-Do($what,$block){try{& $block}catch{Add 'error' $what $_.Exception.Message}}
foreach($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'){
 Try-Do $k {if(Test-Path $k){$p=Get-Item $k; foreach($n in $p.GetValueNames()){Add 'Run key' $n $p.GetValue($n)}}}}
foreach($k in 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon','HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'){
 Try-Do $k {if(Test-Path $k){$p=Get-Item $k; foreach($n in 'Shell','Userinit'){$v=$p.GetValue($n); if($v){Add 'Winlogon' $n $v}}}}}
Try-Do 'image hijacks' {Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object {$v=$_.GetValue('Debugger'); if($v){Add 'IFEO debugger' $_.PSChildName $v}}}
foreach($d in [Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup')){
 Try-Do $d {Get-ChildItem -LiteralPath $d -File -Force | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
  $f=$_; Try-Do $f.Name {$c=$f.FullName; if($f.Extension -eq '.lnk'){$l=(New-Object -ComObject WScript.Shell).CreateShortcut($c); $c=$l.TargetPath+' '+$l.Arguments}; Add 'Startup folder' $f.Name $c}}}}
Try-Do 'scheduled tasks' {Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'} | ForEach-Object {$t=$_; foreach($a in $t.Actions){if($a.Execute){Add 'scheduled task' ($t.TaskPath+$t.TaskName) ($a.Execute+' '+$a.Arguments)}}}}
Try-Do 'services' {Get-CimInstance Win32_Service | Where-Object {$_.StartMode -eq 'Auto' -and $_.PathName -and $_.PathName -notmatch '\\Windows\\System32\\svchost\.exe'} | ForEach-Object {Add 'service' $_.Name $_.PathName}}
Try-Do 'WMI consumers' {foreach($class in 'CommandLineEventConsumer','ActiveScriptEventConsumer'){Get-CimInstance -Namespace root/subscription -ClassName $class | ForEach-Object {Add 'WMI consumer' $_.Name ([string]$_.CommandLineTemplate+[string]$_.ScriptText)}}}
ConvertTo-Json -InputObject @($out) -Compress"#;

const WINDOWS_DNS: &str = "$ErrorActionPreference='Stop'; ConvertTo-Json -Compress -InputObject @(Get-DnsClientServerAddress | Where-Object {$_.ServerAddresses} | ForEach-Object {$a=$_.InterfaceAlias; $_.ServerAddresses | ForEach-Object {[pscustomobject]@{adapter=[string]$a;server=[string]$_}}})";

// Installed programs, running processes and whether Remote Desktop accepts connections.
const WINDOWS_PRESENT: &str = r#"$ErrorActionPreference='SilentlyContinue'
$out=@()
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object {$_.DisplayName} | ForEach-Object {$out+=[pscustomobject]@{place='installed';name=[string]$_.DisplayName}}
Get-Process | ForEach-Object {$out+=[pscustomobject]@{place='running';name=[string]$_.ProcessName}}
if((Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0){$out+=[pscustomobject]@{place='rdp';name='on'}}
if($out.Count -eq 0){throw 'nothing listed'}
ConvertTo-Json -InputObject @($out) -Compress"#;

const WINDOWS_PROFILES: &str = "$ErrorActionPreference='Stop'; ConvertTo-Json -Compress -InputObject @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {[pscustomobject]@{name=[string]$_.Name;enabled=[string]$_.Enabled;inbound=[string]$_.DefaultInboundAction;outbound=[string]$_.DefaultOutboundAction;logblocked=[string]$_.LogBlocked}})";

const WINDOWS_CONNECTIONS: &str = "$ErrorActionPreference='Stop'; $n=@{}; Get-Process | ForEach-Object {$n[[int]$_.Id]=$_.ProcessName}; ConvertTo-Json -Compress -InputObject @(Get-NetTCPConnection -State Listen,Established | ForEach-Object {[pscustomobject]@{state=[string]$_.State;local=$_.LocalAddress+':'+$_.LocalPort;remote=$_.RemoteAddress+':'+$_.RemotePort;process=$n[[int]$_.OwningProcess]}}; Get-NetUDPEndpoint | ForEach-Object {[pscustomobject]@{state='Listen';local='udp '+$_.LocalAddress+':'+$_.LocalPort;remote='';process=$n[[int]$_.OwningProcess]}})";

const WINDOWS_REDIRECTS: &str = r#"$ErrorActionPreference='Stop'
$out=@()
foreach($hive in 'HKLM','HKCU'){foreach($v in 'Google\Chrome','Microsoft\Edge','BraveSoftware\Brave','Mozilla\Firefox'){
 $root="${hive}:\Software\Policies\$v"
 if(Test-Path $root){@(Get-Item $root)+@(Get-ChildItem $root -Recurse) | ForEach-Object {$k=$_; foreach($n in $k.GetValueNames()){
  $out+=[pscustomobject]@{source=$k.Name;name=$n;value=[string]$k.GetValue($n)}}}}}}
$i=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
foreach($n in 'ProxyEnable','ProxyServer','AutoConfigURL'){if($null -ne $i.$n -and [string]$i.$n -ne ''){
 $out+=[pscustomobject]@{source='Windows proxy';name=$n;value=[string]$i.$n}}}
ConvertTo-Json -InputObject @($out) -Compress"#;

fn powershell(runner: &dyn CommandRunner, script: &str) -> Result<String, String> {
    // Without this, non-ASCII names arrive in the console's legacy code page.
    let script = format!(
        "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8\n{script}"
    );
    runner.run(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    )
}

/// Settings files larger than this are not read; real ones are far smaller.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Reads a regular file. `Ok(None)` means it does not exist.
fn read(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(fail(e)),
    };
    // A FIFO planted in an autostart folder would otherwise hang the scan.
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err(format!(
            "{}: not a regular file of a reasonable size",
            path.display()
        ));
    }
    std::fs::read(path).map(Some).map_err(fail)
}

fn read_text(path: &Path, report: &mut Report) -> Option<String> {
    match read(path) {
        Ok(bytes) => bytes.map(|b| String::from_utf8_lossy(&b).into_owned()),
        Err(e) => {
            report.skipped("file", &e);
            None
        }
    }
}

/// Sorted directory entries; a missing directory is simply empty.
fn list(dir: &Path, report: &mut Report) -> Vec<PathBuf> {
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            let mut out: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            out.sort();
            out
        }
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                report.skipped("folder", &format!("{}: {e}", dir.display()));
            }
            Vec::new()
        }
    }
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Profile folders (or their parent) for each Chromium-family browser.
pub fn chromium_roots(roots: &Roots) -> Vec<(&'static str, PathBuf)> {
    let (base, list): (PathBuf, &[(&str, &str)]) = match roots.os {
        Os::Windows => (
            roots.home.join("AppData"),
            &[
                ("Chrome", "Local/Google/Chrome/User Data"),
                ("Edge", "Local/Microsoft/Edge/User Data"),
                ("Brave", "Local/BraveSoftware/Brave-Browser/User Data"),
                ("Opera", "Roaming/Opera Software/Opera Stable"),
                ("Opera GX", "Roaming/Opera Software/Opera GX Stable"),
            ],
        ),
        Os::Linux => (
            roots.home.join(".config"),
            &[
                ("Chrome", "google-chrome"),
                ("Chromium", "chromium"),
                ("Edge", "microsoft-edge"),
                ("Brave", "BraveSoftware/Brave-Browser"),
                ("Opera", "opera"),
            ],
        ),
        Os::Mac => (
            roots.home.join("Library/Application Support"),
            &[
                ("Chrome", "Google/Chrome"),
                ("Edge", "Microsoft Edge"),
                ("Brave", "BraveSoftware/Brave-Browser"),
                ("Opera", "com.operasoftware.Opera"),
            ],
        ),
    };
    list.iter().map(|(n, p)| (*n, base.join(p))).collect()
}

/// Runs the browser checks.
pub fn browsers(roots: &Roots, known_bad: &[String], report: &mut Report) {
    let mut seen_any = false;
    for (browser, root) in chromium_roots(roots) {
        if let Some(json) = read_text(&root.join("Local State"), report) {
            match browsers::chromium_doh(browser, &json) {
                Ok(found) => report.extend(found),
                Err(e) => report.skipped("secure DNS setting", &e),
            }
        }
        let mut profiles = vec![root.clone()];
        profiles.extend(list(&root, report).into_iter().filter(|p| {
            let n = name_of(p);
            n == "Default" || n.starts_with("Profile ")
        }));
        // Opera GX keeps extra profiles one level down.
        profiles.extend(list(&root.join("_side_profiles"), report));
        for dir in profiles {
            let mut extensions = std::collections::BTreeMap::new();
            for file in ["Preferences", "Secure Preferences"] {
                let Some(json) = read_text(&dir.join(file), report) else {
                    continue;
                };
                seen_any = true;
                let label = format!("{browser}/{}", name_of(&dir));
                match browsers::chromium_settings(&label, &json) {
                    Ok(found) => report.extend(found),
                    Err(e) => report.skipped("browser settings", &e),
                }
                for ext in browsers::chromium_extensions(&json).unwrap_or_default() {
                    extensions.insert(ext.id.clone(), (label.clone(), ext));
                }
            }
            for (label, ext) in extensions.into_values() {
                report.push(browsers::judge_extension(&label, &ext, known_bad));
            }
        }
    }
    let firefox = roots.home.join(match roots.os {
        Os::Windows => "AppData/Roaming/Mozilla/Firefox/Profiles",
        Os::Linux => ".mozilla/firefox",
        Os::Mac => "Library/Application Support/Firefox/Profiles",
    });
    for dir in list(&firefox, report) {
        let label = format!("Firefox/{}", name_of(&dir));
        // user.js overrides prefs.js at every start, which hijackers rely on.
        for file in ["prefs.js", "user.js"] {
            if let Some(prefs) = read_text(&dir.join(file), report) {
                seen_any = true;
                report.extend(browsers::firefox_settings(&label, &prefs));
            }
        }
        match read(&dir.join("search.json.mozlz4")) {
            Ok(Some(bytes)) => match browsers::firefox_search(&label, &bytes) {
                Ok(found) => report.extend(found),
                Err(e) => report.skipped("Firefox default search engine", &e),
            },
            Ok(None) => {}
            Err(e) => report.skipped("Firefox default search engine", &e),
        }
        if let Some(json) = read_text(&dir.join("extensions.json"), report) {
            match browsers::firefox_extensions(&json) {
                Ok(all) => {
                    for ext in all {
                        report.push(browsers::judge_extension(&label, &ext, known_bad));
                    }
                }
                Err(e) => report.skipped("Firefox extensions", &format!("{label}: {e}")),
            }
        }
    }
    if !seen_any {
        report.skipped("browsers", "no browser profile found for this user");
    }
    let hosts = roots.system.join(match roots.os {
        Os::Windows => "Windows/System32/drivers/etc/hosts",
        _ => "etc/hosts",
    });
    match read_text(&hosts, report) {
        Some(content) => report.extend(browsers::hosts_file(&content)),
        None => report.skipped("hosts file", "not readable"),
    }
}

/// Safari keeps its settings behind macOS privacy protection, so ask the system.
fn safari(runner: &dyn CommandRunner, report: &mut Report) {
    for point in [
        "com.apple.Safari.web-extension",
        "com.apple.Safari.extension",
        "com.apple.Safari.content-blocker",
    ] {
        match runner.run("pluginkit", &["-mAvvv", "-p", point]) {
            Ok(out) => report.extend(browsers::safari_extensions(&out)),
            Err(e) => report.skipped("Safari extensions", &e),
        }
    }
    match runner.run("defaults", &["read", "com.apple.Safari", "HomePage"]) {
        Ok(url) if url.contains("://") && !browsers::is_trusted(url.trim()) => {
            report.push(
                crate::report::Finding::new(
                    "browser",
                    crate::report::Severity::Warn,
                    "Safari",
                    &format!("home page is {}", url.trim()),
                )
                .action("Check this setting in Safari and reset it if you did not choose it"),
            );
        }
        Ok(_) => {}
        Err(_) => report.skipped(
            "Safari home page",
            "not readable without Full Disk Access, or never set",
        ),
    }
    report.skipped(
        "Safari search engine",
        "check Safari > Settings > Search by hand",
    );
}

/// Resolver settings.
pub fn dns_settings(roots: &Roots, runner: &dyn CommandRunner, report: &mut Report) {
    let found = match roots.os {
        Os::Windows => powershell(runner, WINDOWS_DNS).and_then(|j| dns::windows(&j)),
        Os::Linux => match read(&roots.system.join("etc/resolv.conf")) {
            Ok(Some(b)) => Ok(dns::resolv_conf(&String::from_utf8_lossy(&b))),
            Ok(None) => Err("no resolv.conf".into()),
            Err(e) => Err(e),
        },
        Os::Mac => runner
            .run("scutil", &["--dns"])
            .map(|out| dns::scutil(&out)),
    };
    match found {
        Ok(found) => report.extend(found),
        Err(e) => report.skipped("DNS settings", &e),
    }
}

/// Remote access tools, from what is installed, running, listening or starting.
pub fn remote_access(roots: &Roots, runner: &dyn CommandRunner, report: &mut Report) {
    let mut seen: Vec<remote::Sighting> = Vec::new();
    // Startup entries and listeners were already collected; reuse them.
    for f in &report.findings {
        if f.check == "startup" {
            let command = f.detail.split("; command: ").last().unwrap_or("");
            seen.push(("starts".into(), f.subject.clone()));
            seen.push(("starts".into(), remote::program_of(command).into()));
        } else if f.check == "firewall" && f.detail.starts_with("listening on") {
            seen.push(("listening".into(), f.subject.clone()));
        }
    }
    match roots.os {
        Os::Windows => match powershell(runner, WINDOWS_PRESENT).and_then(|j| startup::rows(&j)) {
            Ok(rows) => {
                for row in rows {
                    let (place, name) =
                        (startup::field(&row, "place"), startup::field(&row, "name"));
                    if place == "rdp" {
                        report.push(
                            crate::report::Finding::new("remote access", crate::report::Severity::Review, "Remote Desktop", "Windows accepts Remote Desktop connections")
                                .action("Turn it off in Settings > System > Remote Desktop unless you use it"),
                        );
                    } else {
                        seen.push((place, name));
                    }
                }
            }
            Err(e) => report.skipped("installed and running remote access tools", &e),
        },
        Os::Linux => match runner.run("ps", &["-eo", "comm="]) {
            Ok(out) => seen.extend(out.lines().map(|l| ("running".into(), l.trim().into()))),
            Err(e) => report.skipped("running remote access tools", &e),
        },
        Os::Mac => {
            for app in list(&roots.system.join("Applications"), report) {
                seen.push(("installed".into(), name_of(&app)));
            }
            match runner.run("ps", &["-axco", "command="]) {
                Ok(out) => seen.extend(out.lines().map(|l| ("running".into(), l.trim().into()))),
                Err(e) => report.skipped("running remote access tools", &e),
            }
        }
    }
    report.extend(remote::judge(&seen));
}

/// Runs the startup and scheduled-task checks.
pub fn startup(roots: &Roots, runner: &dyn CommandRunner, report: &mut Report) {
    let mut entries = Vec::new();
    match roots.os {
        Os::Windows => {
            match powershell(runner, WINDOWS_STARTUP).and_then(|j| startup::windows_json(&j)) {
                Ok(found) => {
                    // Sections that failed inside the script are unchecked, not clean.
                    let (errors, found): (Vec<_>, Vec<_>) =
                        found.into_iter().partition(|e| e.source == "error");
                    for e in errors {
                        report.skipped("startup items", &format!("{}: {}", e.name, e.command));
                    }
                    report.skipped(
                        "COM-handler scheduled tasks",
                        "they have no command line to grade",
                    );
                    entries = found;
                }
                Err(e) => report.skipped("startup items", &e),
            }
        }
        Os::Linux => {
            for (dir, system) in [("etc/cron.d", true), ("var/spool/cron/crontabs", false)] {
                for file in list(&roots.system.join(dir), report) {
                    if let Some(t) = read_text(&file, report) {
                        entries.extend(startup::crontab(&name_of(&file), &t, system));
                    }
                }
            }
            if let Some(t) = read_text(&roots.system.join("etc/crontab"), report) {
                entries.extend(startup::crontab("crontab", &t, true));
            }
            for (source, dir) in [
                ("systemd", roots.system.join("etc/systemd/system")),
                ("systemd user", roots.home.join(".config/systemd/user")),
                ("autostart", roots.home.join(".config/autostart")),
                ("autostart", roots.system.join("etc/xdg/autostart")),
            ] {
                for file in list(&dir, report) {
                    let name = name_of(&file);
                    if (name.ends_with(".service") || name.ends_with(".desktop"))
                        && let Some(t) = read_text(&file, report)
                    {
                        entries.extend(startup::unit_file(source, &name, &t));
                    }
                }
            }
        }
        Os::Mac => {
            for (source, dir) in [
                (
                    "LaunchAgent (user)",
                    roots.home.join("Library/LaunchAgents"),
                ),
                ("LaunchAgent", roots.system.join("Library/LaunchAgents")),
                ("LaunchDaemon", roots.system.join("Library/LaunchDaemons")),
            ] {
                for file in list(&dir, report) {
                    if file.extension().is_some_and(|e| e == "plist") {
                        let parsed = read(&file).and_then(|bytes| match bytes {
                            Some(b) => startup::launch_plist(source, &name_of(&file), &b),
                            None => Ok(None),
                        });
                        match parsed {
                            Ok(entry) => entries.extend(entry),
                            Err(e) => report.skipped("launch item", &e),
                        }
                    }
                }
            }
        }
    }
    report.extend(startup::judge(&entries));
}

/// Runs the firewall and connection checks.
pub fn firewall(roots: &Roots, runner: &dyn CommandRunner, report: &mut Report) {
    let connections = match roots.os {
        Os::Windows => {
            match powershell(runner, WINDOWS_PROFILES).and_then(|j| firewall::windows_profiles(&j))
            {
                Ok(found) => report.extend(found),
                Err(e) => report.skipped("firewall profiles", &e),
            }
            let log = roots
                .system
                .join("Windows/System32/LogFiles/Firewall/pfirewall.log");
            if let Some(text) = read_text(&log, report) {
                for (key, count) in firewall::parse_log(&text).counts {
                    report.push(crate::report::Finding::new(
                        "firewall",
                        crate::report::Severity::Info,
                        &key,
                        &format!("{count} packets in the firewall log"),
                    ));
                }
            } else {
                report.skipped(
                    "firewall log",
                    "not present (logging is off or needs admin)",
                );
            }
            powershell(runner, WINDOWS_CONNECTIONS).and_then(|j| firewall::windows_connections(&j))
        }
        Os::Linux => {
            match runner.run("ufw", &["status"]) {
                Ok(out) => report.push(firewall::ufw_status(&out)),
                Err(e) => report.skipped("firewall", &format!("ufw unavailable ({e})")),
            }
            runner.run("ss", &["-tunapH"]).map(|out| firewall::ss(&out))
        }
        Os::Mac => {
            match runner.run(
                "/usr/libexec/ApplicationFirewall/socketfilterfw",
                &["--getglobalstate"],
            ) {
                Ok(out) => report.push(firewall::mac_firewall(&out)),
                Err(e) => report.skipped("firewall", &e),
            }
            Err("connection listing is not implemented on macOS".to_string())
        }
    };
    match connections {
        Ok(list) => report.extend(firewall::judge_connections(&list)),
        Err(e) => report.skipped("connections", &e),
    }
}

/// Every read-only check.
pub fn all(roots: &Roots, runner: &dyn CommandRunner, known_bad: &[String]) -> Report {
    let mut report = Report::default();
    browsers(roots, known_bad, &mut report);
    if roots.os == Os::Windows {
        match powershell(runner, WINDOWS_REDIRECTS).and_then(|j| browsers::windows_redirects(&j)) {
            Ok(found) => report.extend(found),
            Err(e) => report.skipped("browser policies and system proxy", &e),
        }
        report.skipped(
            "administrator-only items",
            "without elevation some scheduled tasks and the firewall log are not visible",
        );
    }
    if roots.os == Os::Mac {
        safari(runner, &mut report);
    }
    startup(roots, runner, &mut report);
    firewall(roots, runner, &mut report);
    dns_settings(roots, runner, &mut report);
    // Last, because it reads what the startup and firewall checks found.
    remote_access(roots, runner, &mut report);
    if roots.os == Os::Windows {
        match power::check(runner) {
            Ok(finding) => report.push(finding),
            Err(e) => report.skipped("power plan", &e),
        }
    } else {
        report.skipped("power plan", "only implemented for Windows");
    }
    report
}
