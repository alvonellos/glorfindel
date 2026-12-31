# Changelog

Notable changes to Glorfindel. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org). Before 1.0, a new minor version may
change stored data; the notes will say so.

Each crate has its own changelog where it needs more detail.

## [Unreleased]

The first version, 0.1.0.

### Added

- Scan engine: one read for every hash, urgent files first, continues after an
  interruption, a Merkle root over the finished result.
- Ledger: append-only and hash-chained, split into sealed epochs with a Merkle
  root each, and public timestamps through OpenTimestamps.
- Search index in SQLite, rebuilt from the ledger at any time.
- Lookups by hash at VirusTotal, MalwareBazaar, CIRCL hashlookup, NSRL and ClamAV,
  with rate limits, a request log and keys in the system's credential store.
- Checks of browsers, startup items, scheduled tasks, firewall, DNS, remote access
  tools and the power plan.
- Quarantine with confirmation and restore, and database export.
- `glorfindel remediate`: list, tick, quarantine, restore, purge and recover flagged
  files. Without `--yes` it only shows what it would do. A copy of the program named
  `aragorn` starts in this mode.
- `glorfindel scan --markers`: a small hidden file in each folder that says when it was
  scanned, with a Merkle root over its files and subfolders. `glorfindel markers check`
  and `markers remove` compare them with the ledger and take them out. Off unless asked
  for, and never a reason to skip a file.
- `glorfindel remediate rule --tick-from 50` ticks suspicious files by their score, which
  is a plain sum shown next to each file. Off by default, and ticking moves nothing.
- End-to-end tests with fake services on Windows, Linux and Mac, a weekly full drive
  scan, and a detection test for virtual machines (`docs/testing/vm-detection.md`).
- Pairing of several computers, with one elected server.
- Local API, terminal interface and command line.

### Fixed

- Macs can send network packets over 9 KB, so a vote with a long request log arrives.
- A program that starts running moves to the front of the lookups even if its file
  did not change. New exclusions also apply to a scan that was interrupted.
- A file found on a local list no longer uses up a request.
- Requests keep their full distance after a slow start, and a restart no longer
  makes old requests look recent.
- `glorfindel net run --check` tries a failed lookup again, and reaches every file.
- `glorfindel check` exits with 1 while files are still waiting.
- The terminal interface can pause a real scan, and shows what the server recorded.

### Security

- Passwords in quotes are hidden completely, also when they contain `;` or `&`.
- Two exports to the same place can no longer mix their files.
- A damaged ledger is never shortened to make it readable.
- Answers from outside sources expire and are asked again.
