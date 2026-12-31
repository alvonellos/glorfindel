//! Whole frames at 80x20, so any change to a screen is seen in review.
//! If a change is intended, update the frame here in the same commit.

mod common;

use common::*;
use glorfindel_tui::ui;

fn check(key: &str, expected: &[&str]) {
    let mut app = done_app();
    keys(&mut app, key);
    let drawn = ui::render_to_string(&mut app, 80, 20);
    let drawn: Vec<&str> = drawn.lines().map(str::trim_end).collect();
    assert_eq!(
        drawn,
        expected,
        "screen {key} changed:\n{}",
        drawn.join("\n")
    );
}

#[test]
fn scan_frame() {
    check(
        "1",
        &[
            r"glorfindel [SAMPLE DATA] leader: atlas  VT left today: 388/500",
            r" 1 Scan  2 Files  3 Search  4 Computers  5 Actions",
            r"┌Scan──────────────────────────────────────────────────────────────────────────┐",
            r"│State:  finished                                                              │",
            r"│Folder: C:\                                                                   │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"┌──────────────────────────────────────────────────────────────────────────────┐",
            r"│█████████████████████████████████9 / 9 files █████████████████████████████████│",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"MALICIOUS           2                   PENDING             1",
            r"SUSPICIOUS          1                   NOT CHECKED         1",
            r"ERROR               1                   NO DETECTIONS       1",
            r"NOT FOUND           1                   KNOWN GOOD          1",
            r"",
            r"",
            r"",
            r"",
            r"",
            r"Press s to scan, ? for help",
            r"s scan  x cancel  Tab next  ? help  q quit",
        ],
    );
}

#[test]
fn files_frame() {
    check(
        "2",
        &[
            r"glorfindel [SAMPLE DATA] leader: atlas  VT left today: 388/500",
            r" 1 Scan  2 Files  3 Search  4 Computers  5 Actions",
            r"┌Files: all (9)────────────────────────────────────────────────────────────────┐",
            r"│MALICIOUS     atlas      C:\Users\user\Downloads\invoice_2026.pdf.exe         │",
            r"│MALICIOUS     atlas    ! C:\Users\user\Desktop\holiday<U+202E>gpj.scr         │",
            r"│SUSPICIOUS    boreas     C:\Users\user\AppData\Roaming\updater\svchost.exe    │",
            r"│ERROR         boreas     C:\Temp\locked.dll                                   │",
            r"│NOT FOUND     cirdan     C:\Tools\homebrew-script.ps1                         │",
            r"│PENDING       atlas      C:\Users\user\Downloads\driver_setup.msi             │",
            r"│NOT CHECKED   atlas      C:\Users\user\.ssh\deploy.sh                         │",
            r"│NO DETECTIONS atlas      C:\Program Files\7-Zip\7z.exe                        │",
            r"│KNOWN GOOD    atlas      C:\Windows\System32\notepad.exe                      │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to scan, ? for help",
            r"Enter details  f filter  / search  ? help  q quit",
        ],
    );
}

#[test]
fn search_frame() {
    check(
        "3",
        &[
            r"glorfindel [SAMPLE DATA] leader: atlas  VT left today: 388/500",
            r" 1 Scan  2 Files  3 Search  4 Computers  5 Actions",
            r"┌Path or SHA-256 (press /)─────────────────────────────────────────────────────┐",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"┌Results (0)───────────────────────────────────────────────────────────────────┐",
            r"│Type part of a path or a hash.                                                │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to scan, ? for help",
            r"Tab next  / search  ? help  q quit",
        ],
    );
}

#[test]
fn computers_frame() {
    check(
        "4",
        &[
            r"glorfindel [SAMPLE DATA] leader: atlas  VT left today: 388/500",
            r" 1 Scan  2 Files  3 Search  4 Computers  5 Actions",
            r"┌Computers (4 of 5 online)─────────────────────────────────────────────────────┐",
            r"│atlas       LEADER  online   14d 8h 0m         48211 files                    │",
            r"│boreas      member  online   4d 15h 45m        31904 files                    │",
            r"│cirdan      member  online   1d 0h 2m          12077 files                    │",
            r"│durin       member  OFFLINE  -                     0 files                    │",
            r"│elros       member  online   0d 1h 2m            940 files                    │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to scan, ? for help",
            r"Tab next  / search  ? help  q quit",
        ],
    );
}

#[test]
fn actions_frame() {
    check(
        "5",
        &[
            r"glorfindel [SAMPLE DATA] leader: atlas  VT left today: 388/500",
            r" 1 Scan  2 Files  3 Search  4 Computers  5 Actions",
            r"┌After-actions (7 left)────────────────────────────────────────────────────────┐",
            r"│[ ] Disconnect affected computers from the network (2 malicious file(s))      │",
            r"│[ ] Quarantine or remove the 2 malicious file(s); do not open them            │",
            r"│[ ] Change passwords used on affected computers, from a different computer    │",
            r"│[ ] Review 1 suspicious file(s) before running them                           │",
            r"│[ ] Check where 1 unknown file(s) came from; unknown is not safe              │",
            r"│[ ] Come back for 1 pending lookup(s) once quota resets                       │",
            r"│[ ] Retry 1 failed lookup(s)                                                  │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to scan, ? for help",
            r"Space tick off  ? help  q quit",
        ],
    );
}

#[test]
fn help_frame() {
    check(
        "?",
        &[
            r"glorfindel [SAMPLE DATA] leader: atlas  VT left today: 388/500",
            r" 1 Scan  2 Files  3 Search  4 Computers  5 Actions",
            r"┌Scan──────────────────────────────────────────────────────────────────────────┐",
            r"│State:  finished                                                              │",
            r"│F┌Keys──────────────────────────────────────────────────────────────────────┐ │",
            r"└─│1-5 or Tab   change screen                                                │─┘",
            r"┌─│s            start a scan                                                 │─┐",
            r"│█│x            cancel the scan                                              │█│",
            r"└─│/            search                                                       │─┘",
            r"MA│j k arrows   move; PgUp PgDn g G                                          │",
            r"SU│Enter        file details                                                 │",
            r"ER│f            filter files by verdict                                      │",
            r"NO│Space        tick off an action                                           │",
            r"  │q or Ctrl-C  quit                                                         │",
            r"  │Any key closes this.                                                      │",
            r"  └──────────────────────────────────────────────────────────────────────────┘",
            r"",
            r"",
            r"Press s to scan, ? for help",
            r"s scan  x cancel  Tab next  ? help  q quit",
        ],
    );
}
