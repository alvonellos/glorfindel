use super::*;

/// A program file and a folder of entries that point to it.
struct Setup {
    dir: tempfile::TempDir,
    program: PathBuf,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("my program.exe");
    fs::write(&program, "x").unwrap();
    Setup { dir, program }
}

impl Setup {
    /// Write an entry into a new folder and return the folder.
    fn entry(&self, folder: &str, name: &str, text: &str) -> PathBuf {
        let folder = self.dir.path().join(folder);
        fs::create_dir_all(&folder).unwrap();
        let program = self.program.to_str().unwrap();
        fs::write(folder.join(name), text.replace("PROGRAM", program)).unwrap();
        folder
    }
}

#[test]
fn this_test_program_is_found_running() {
    let me = paths::tidy(&std::env::current_exe().unwrap()).unwrap();
    let found = urgent_files(&Places::default());
    assert!(found.contains(&(me, Tier::Running)));
}

#[test]
fn every_kind_of_startup_entry_leads_to_its_program() {
    let s = setup();
    let desktop = s.entry(
        "autostart",
        "a.desktop",
        "[Desktop Entry]\nExec=\"PROGRAM\" %u",
    );
    let places = [
        Places {
            startup: vec![desktop],
            ..Places::default()
        },
        Places {
            tasks: vec![
                s.entry("tasks/nested", "t", "<Command>PROGRAM</Command>")
                    .parent()
                    .unwrap()
                    .to_owned(),
            ],
            ..Places::default()
        },
        Places {
            units: vec![s.entry("units", "u.service", "ExecStart=\"PROGRAM\" -d")],
            ..Places::default()
        },
        Places {
            launchd: vec![s.entry("launchd", "p", "<key>Program</key><string>PROGRAM</string>")],
            ..Places::default()
        },
    ];
    for places in places {
        assert!(startup(&places).contains(&s.program), "{places:?}");
    }
}

#[cfg(unix)]
#[test]
fn cron_tables_can_be_single_files() {
    let s = setup();
    let plain = s.dir.path().join("job");
    fs::write(&plain, "x").unwrap();
    let line = format!("@daily root {}", plain.display());
    let table = s.entry("cron", "crontab", &line).join("crontab");
    let places = Places {
        cron: vec![table],
        ..Places::default()
    };
    assert_eq!(startup(&places), [plain]);
}

#[test]
fn desktop_shortcuts_and_loose_programs() {
    let s = setup();
    let desktop = s.entry("Desktop", "app.desktop", "Exec=\"PROGRAM\"");
    s.entry("Desktop", "loose.exe", "x");
    s.entry("Desktop", "notes.txt", "x");
    s.entry("Desktop", "broken.lnk", "not really a shortcut");
    let places = Places {
        desktops: vec![desktop.clone()],
        ..Places::default()
    };
    let found = shortcuts(&places);
    assert!(found.contains(&s.program));
    assert!(found.contains(&desktop.join("loose.exe")));
    assert!(!found.contains(&desktop.join("notes.txt")));
}

#[cfg(unix)]
#[test]
fn links_on_the_desktop_are_followed() {
    let s = setup();
    let desktop = s.entry("Desktop", "x.txt", "x");
    std::os::unix::fs::symlink(&s.program, desktop.join("link")).unwrap();
    let places = Places {
        desktops: vec![desktop],
        ..Places::default()
    };
    assert_eq!(shortcuts(&places), [s.program.canonicalize().unwrap()]);
}

#[cfg(windows)]
#[test]
fn windows_shortcuts_are_followed() {
    let s = setup();
    let desktop = s.entry("Desktop", "x.txt", "x");
    let made = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command"])
        .arg(format!(
            "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{}');\
             $s.TargetPath='{}';$s.Save()",
            desktop.join("app.lnk").display(),
            s.program.display()
        ))
        .status()
        .unwrap();
    assert!(made.success());
    let places = Places {
        desktops: vec![desktop],
        ..Places::default()
    };
    let found: Vec<_> = shortcuts(&places)
        .iter()
        .map(|p| paths::tidy(p).unwrap())
        .collect();
    assert_eq!(found, [paths::tidy(&s.program).unwrap()]);
}

#[test]
fn the_most_urgent_reason_wins() {
    let s = setup();
    let text = "Exec=\"PROGRAM\"";
    let places = Places {
        startup: vec![s.entry("autostart", "a.desktop", text)],
        desktops: vec![s.entry("Desktop", "a.desktop", text)],
        ..Places::default()
    };
    let program = paths::tidy(&s.program).unwrap();
    let found = urgent_files(&places);
    let reasons: Vec<_> = found.iter().filter(|(p, _)| *p == program).collect();
    assert_eq!(reasons, [&(program.clone(), Tier::Startup)]);
    assert!(found.is_sorted_by_key(|(_, tier)| *tier));
}

#[test]
fn missing_targets_and_odd_files_are_ignored() {
    let s = setup();
    assert_eq!(resolve("/no/such/program --flag"), None);
    assert_eq!(locate("some/relative/path"), None);
    assert_eq!(locate("surely-no-program-has-this-name"), None);
    let known = if cfg!(windows) { "cmd.exe" } else { "sh" };
    assert!(locate(known).is_some());
    assert!(files_in(&s.dir.path().join("missing"), 3).is_empty());
    let big = s.dir.path().join("big");
    fs::write(&big, vec![b' '; 1024 * 1024 + 1]).unwrap();
    assert_eq!(read_small(&big), None);
    assert_eq!(read_small(s.dir.path()), None);
}

#[test]
fn each_platform_has_its_usual_places() {
    let home = Path::new("/home/x");
    let env = |name: &str| (name != "OneDrive").then(|| PathBuf::from(format!("/{name}")));
    let windows = Places::windows(home, &env);
    assert_eq!(windows.startup.len(), 2);
    assert_eq!(windows.tasks, [Path::new("/SystemRoot/System32/Tasks")]);
    assert_eq!(
        windows.desktops,
        [Path::new("/home/x/Desktop"), Path::new("/PUBLIC/Desktop")]
    );
    let linux = Places::linux(home);
    assert!(linux.units.contains(&home.join(".config/systemd/user")));
    let macos = Places::macos(home);
    assert!(macos.launchd.contains(&home.join("Library/LaunchAgents")));
    assert!(!Places::current().desktops.is_empty());
}
