//! Whole frames at 80x24, so any change to a screen is seen in review.
//! If a change is intended, update the frame here in the same commit.

mod common;

use common::*;
use glorfindel_tui::ui;

fn check(key: &str, expected: &[&str]) {
    let mut app = done_app();
    keys(&mut app, key);
    let drawn = ui::render_to_string(&mut app, 80, 24);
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
            r"glorfindel [SAMPLE DATA] server: atlas  VT lookups left today: 388 of 500",
            r" 1 Home  2 Files  3 Search  4 Computers  5 Actions",
            r"┌This computer─────────────────────────┐┌Network───────────────────────────────┐",
            r"│Reading this computer...              ││Computers 4 of 5 online  server atlas │",
            r"│                                      ││Down -  Up -                          │",
            r"│                                      ││Multicast -  Broadcast -  SNMP -      │",
            r"│                                      ││  atlas         online (you)          │",
            r"│                                      ││  boreas        online                │",
            r"│                                      ││  cirdan        online                │",
            r"│                                      ││  durin         OFFLINE               │",
            r"│                                      ││  elros         online                │",
            r"└──────────────────────────────────────┘└──────────────────────────────────────┘",
            r"┌Scanned───────────────────────────────────────────────────────────────────────┐",
            r"│Finished: 9 of 9 files  C:\                                                   │",
            r"│DIRTY 2  QUESTIONABLE 6  NO DETECTIONS 1  2 malicious file(s): press 5.       │",
            r"│      Status        Name                                  Why            Hits │",
            r"│[ ]   DIRTY         invoice_2026.pdf.exe                  MALICIOUS      58   │",
            r"│[ ] ! DIRTY         holiday<U+202E>gpj.scr                MALICIOUS      -    │",
            r"│[ ]   QUESTIONABLE  svchost.exe                           SUSPICIOUS     6    │",
            r"│[ ]   QUESTIONABLE  locked.dll                            ERROR          -    │",
            r"│[ ]   QUESTIONABLE  homebrew-script.ps1                   UNKNOWN        -    │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to start a scan, ? for help",
            r"s scan  p pause  x cancel  Space mark  Enter details  ? help  q quit",
        ],
    );
}

#[test]
fn files_frame() {
    check(
        "2",
        &[
            r"glorfindel [SAMPLE DATA] server: atlas  VT lookups left today: 388 of 500",
            r" 1 Home  2 Files  3 Search  4 Computers  5 Actions",
            r"┌Files: all (9)  ! = disguised name────────────────────────────────────────────┐",
            r"│      Status        Name                                  Why            Hits │",
            r"│[ ]   DIRTY         invoice_2026.pdf.exe                  MALICIOUS      58   │",
            r"│[ ] ! DIRTY         holiday<U+202E>gpj.scr                MALICIOUS      -    │",
            r"│[ ]   QUESTIONABLE  svchost.exe                           SUSPICIOUS     6    │",
            r"│[ ]   QUESTIONABLE  locked.dll                            ERROR          -    │",
            r"│[ ]   QUESTIONABLE  homebrew-script.ps1                   UNKNOWN        -    │",
            r"│[ ]   QUESTIONABLE  driver_setup.msi                      WAITING        -    │",
            r"│[ ]   QUESTIONABLE  deploy.sh                             SKIPPED        -    │",
            r"│[ ]   QUESTIONABLE  notepad.exe                           KNOWN SOFTWARE -    │",
            r"│[ ]   NO DETECTIONS 7z.exe                                NO DETECTIONS  0    │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to start a scan, ? for help",
            r"1-5 screens  Space mark  Enter details  f filter  ? help  q quit",
        ],
    );
}

#[test]
fn search_frame() {
    check(
        "3",
        &[
            r"glorfindel [SAMPLE DATA] server: atlas  VT lookups left today: 388 of 500",
            r" 1 Home  2 Files  3 Search  4 Computers  5 Actions",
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
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to start a scan, ? for help",
            r"1-5 screens  s scan  / search  ? help  q quit",
        ],
    );
}

#[test]
fn computers_frame() {
    check(
        "4",
        &[
            r"glorfindel [SAMPLE DATA] server: atlas  VT lookups left today: 388 of 500",
            r" 1 Home  2 Files  3 Search  4 Computers  5 Actions",
            r"┌Computers (4 of 5 online)─────────────────────────────────────────────────────┐",
            r"│atlas       SERVER  online   14d 8h 0m         48211 files (you)              │",
            r"│boreas              online   4d 15h 45m        31904 files                    │",
            r"│cirdan              online   1d 0h 2m          12077 files                    │",
            r"│durin               OFFLINE  -                     - files                    │",
            r"│elros               online   0d 1h 2m            940 files                    │",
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
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to start a scan, ? for help",
            r"1-5 screens  s scan  / search  ? help  q quit",
        ],
    );
}

#[test]
fn actions_frame() {
    check(
        "5",
        &[
            r"glorfindel [SAMPLE DATA] server: atlas  VT lookups left today: 388 of 500",
            r" 1 Home  2 Files  3 Search  4 Computers  5 Actions",
            r"┌To do: 7 left (Space marks done)──────────────────────────────────────────────┐",
            r"│[ ] Disconnect atlas from the network (2 malicious file(s))                   │",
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
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to start a scan, ? for help",
            r"1-5 screens  s scan  Space mark done  ? help  q quit",
        ],
    );
}

#[test]
fn help_frame() {
    check(
        "?",
        &[
            r"glorfindel [SAMPLE DATA] server: atlas  VT lookups left today: 388 of 500",
            r" 1 Home  2 Files  3 Search  4 Computers  5 Actions",
            r"┌Keys──────────────────────────────────────────────────────────────────────────┐",
            r"│1-5 or Tab   change screen                                                    │",
            r"│s            start a scan                                                     │",
            r"│p            pause or carry on                                                │",
            r"│x            cancel the scan                                                  │",
            r"│/            search                                                           │",
            r"│j k arrows   move; PgUp PgDn g G                                              │",
            r"│Enter        file details                                                     │",
            r"│Space        mark a file for quarantine, or an action done                    │",
            r"│f F Esc      next filter, previous filter, show all                           │",
            r"│q or Ctrl-C  quit                                                             │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"│                                                                              │",
            r"└──────────────────────────────────────────────────────────────────────────────┘",
            r"Press s to start a scan, ? for help",
            r"any key closes this",
        ],
    );
}
