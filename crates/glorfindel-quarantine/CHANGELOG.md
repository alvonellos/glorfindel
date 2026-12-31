# Changelog

## 0.1.0 - 2026-12-31

- First version: auto-ticked flags, confirmed quarantine, restore, purge, crash recovery, audit trail.
- Refuse files signed as part of Windows or macOS.
- Fixed: a reinfection after quarantine or restore was never listed.
- Fixed: a "good" verdict unticked files already judged bad.
- Fixed: restore created folders before its protection check, and a left-over
  vault copy could block quarantine. Recovery only touches names it wrote.
- Fixed: read-only files could not be moved on Windows.
- A rule can tick suspicious files from a chosen score. Off by default, and a person
  still confirms every move.
- A repair is recorded before it starts, and is tried again if it was cut short.
