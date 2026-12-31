//! Startup and scheduled-task tests for all three platforms. 2026-12-31 (Claude).
use glorfindel_checks::report::Severity;
use glorfindel_checks::startup::*;

fn entry(command: &str) -> Entry {
    Entry {
        source: "s".into(),
        name: "n".into(),
        command: command.into(),
    }
}

#[test]
fn each_suspicion_is_recognised() {
    let cases = [
        ("powershell.exe -EncodedCommand AAAA", "encoded PowerShell"),
        ("pwsh /enc AAAA", "encoded PowerShell"),
        ("powershell -e AAAA", "encoded PowerShell"),
        (
            "powershell -WindowStyle Hidden -File a.ps1",
            "hidden window",
        ),
        ("app http://x.test/a", "fetches from the network"),
        ("mshta.exe a.hta", "script host or downloader"),
        ("curl x.test | sh", "pipes into a shell"),
        (
            r"C:\Users\a\AppData\Local\Temp\x.exe",
            "runs from a temporary or download folder",
        ),
        ("/tmp/x", "runs from a temporary or download folder"),
    ];
    for (command, reason) in cases {
        assert!(
            suspicions(command).contains(&reason),
            "{command}: {:?}",
            suspicions(command)
        );
    }
}

#[test]
fn normal_programs_and_flags_are_not_suspicious() {
    for command in [
        r"C:\Windows\System32\SecurityHealthSystray.exe",
        "powershell -ExecutionPolicy Bypass -File a.ps1",
        "/usr/sbin/logrotate /etc/logrotate.conf",
        "app -e production",
        "",
    ] {
        assert!(
            suspicions(command).is_empty(),
            "{command}: {:?}",
            suspicions(command)
        );
    }
}

#[test]
fn judging_scales_with_the_number_of_reasons() {
    let found = judge(&[
        entry("app.exe"),
        entry("mshta a.hta"),
        entry("mshta http://x.test/a"),
        entry("powershell -enc AAAA"),
    ]);
    let got: Vec<_> = found.iter().map(|f| f.severity).collect();
    assert_eq!(
        got,
        [
            Severity::Info,
            Severity::Review,
            Severity::Warn,
            Severity::Warn
        ]
    );
    assert!(found[0].action.is_none() && found[1].action.is_some());
}

#[test]
fn powershell_json_shapes_are_normalised() {
    let one = windows_json(r#"{"source":"Run key","name":"a","command":"c"}"#).unwrap();
    assert_eq!(one.len(), 1);
    let two = windows_json("\u{feff}[{\"name\":\"a\"},{\"name\":null,\"command\":5}]").unwrap();
    assert_eq!(
        (two.len(), two[1].command.as_str(), two[1].name.as_str()),
        (2, "5", "")
    );
    for empty in ["", "  ", "null", "[]"] {
        assert!(windows_json(empty).unwrap().is_empty(), "{empty:?}");
    }
    assert!(windows_json("{oops").is_err());
}

#[test]
fn crontab_skips_comments_variables_and_short_lines() {
    let text = "# c\nPATH=/bin\n\n*/5 * * * * /a --x\n@reboot /b\n1 2 3\n";
    let commands: Vec<_> = crontab("u", text, false)
        .into_iter()
        .map(|e| e.command)
        .collect();
    assert_eq!(commands, ["/a --x", "/b"]);
}

#[test]
fn system_crontabs_drop_the_user_column() {
    let text = "0 * * * * root /a\n@daily root /b c\n";
    let commands: Vec<_> = crontab("s", text, true)
        .into_iter()
        .map(|e| e.command)
        .collect();
    assert_eq!(commands, ["/a", "/b c"]);
}

#[test]
fn unit_and_desktop_files_give_their_commands() {
    let found = unit_file(
        "systemd",
        "x.service",
        "[Service]\nExecStartPre=/no\nExecStart=/a b\nExecStart=\n",
    );
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].command, "/a b");
    assert_eq!(
        unit_file("autostart", "y.desktop", "  Exec=app %U\n")[0].command,
        "app %U"
    );
}

fn plist_xml(body: &str) -> Vec<u8> {
    format!("<?xml version=\"1.0\"?><plist version=\"1.0\">{body}</plist>").into_bytes()
}

#[test]
fn launch_plists_prefer_program_over_argv0() {
    let bytes = plist_xml(
        "<dict><key>Label</key><string>com.x</string><key>Program</key><string>/real</string>\
         <key>ProgramArguments</key><array><string>fake</string><string>-a</string></array></dict>",
    );
    let e = launch_plist("LaunchAgent", "f.plist", &bytes)
        .unwrap()
        .unwrap();
    assert_eq!((e.name.as_str(), e.command.as_str()), ("com.x", "/real -a"));
}

#[test]
fn launch_plists_work_with_only_one_of_the_keys() {
    let only = plist_xml("<dict><key>Program</key><string>/p</string></dict>");
    let e = launch_plist("LaunchDaemon", "f.plist", &only)
        .unwrap()
        .unwrap();
    assert_eq!((e.name.as_str(), e.command.as_str()), ("f.plist", "/p"));
    assert_eq!(launch_plist("x", "f", &plist_xml("<dict/>")).unwrap(), None);
}

#[test]
fn binary_plists_are_read() {
    let mut dict = plist::Dictionary::new();
    dict.insert("Program".into(), "/bin/thing".into());
    let mut bytes = Vec::new();
    plist::Value::Dictionary(dict)
        .to_writer_binary(&mut bytes)
        .unwrap();
    assert_eq!(
        launch_plist("x", "b", &bytes).unwrap().unwrap().command,
        "/bin/thing"
    );
}

#[test]
fn bad_plists_are_errors() {
    assert!(launch_plist("x", "f", b"garbage").is_err());
    assert!(launch_plist("x", "f", &plist_xml("<array/>")).is_err());
}

#[test]
fn short_and_numeric_hidden_window_forms_are_caught() {
    for command in [
        "powershell -w h x",
        "pwsh -win hidden x",
        "powershell -WindowStyle 1 x",
        "powershell /w hidden x",
    ] {
        assert!(suspicions(command).contains(&"hidden window"), "{command}");
    }
    for command in ["powershell -w normal x", "powershell hidden", "app -w h"] {
        assert!(!suspicions(command).contains(&"hidden window"), "{command}");
    }
}

#[test]
fn scripts_and_libraries_in_user_folders_are_caught() {
    let reason = "script or library in a user-writable folder";
    for command in [
        r"rundll32 %APPDATA%\x.dll,Run",
        r"wscript C:\ProgramData\a.vbs",
        r"cmd /c %LOCALAPPDATA%\a.bat",
    ] {
        assert!(suspicions(command).contains(&reason), "{command}");
    }
    assert!(suspicions(r"C:\Users\a\AppData\Local\Discord\Update.exe").is_empty());
    assert!(!suspicions(r"%TMP%\a.exe").is_empty());
}

#[test]
fn hijack_locations_are_warnings_and_normal_winlogon_is_quiet() {
    let at = |source: &str, name: &str, command: &str| {
        judge(&[Entry {
            source: source.into(),
            name: name.into(),
            command: command.into(),
        }])[0]
            .severity
    };
    assert_eq!(at("Winlogon", "Shell", "explorer.exe"), Severity::Info);
    assert_eq!(
        at("Winlogon", "Userinit", r"C:\Windows\system32\userinit.exe,"),
        Severity::Info
    );
    assert_eq!(
        at("Winlogon", "Shell", "explorer.exe,evil.exe"),
        Severity::Warn
    );
    assert_eq!(
        at("Winlogon", "Userinit", r"C:\x\userinit.exe"),
        Severity::Warn
    );
    assert_eq!(at("IFEO debugger", "sethc.exe", "cmd.exe"), Severity::Warn);
    assert_eq!(at("WMI consumer", "c", "app.exe"), Severity::Warn);
}
