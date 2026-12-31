# Changelog

## 0.1.0 (2026-12-31)
- First version: VirusTotal, MalwareBazaar, CIRCL, NSRL and ClamAV sources, persistent
  rate limiting, request log, OS credential store, `set-key` and `check` commands.
- `glorfindel check` and `glorfindel set-key` call these lookups; `setup::build` assembles the sources.
- Daily counts are also read from the ledger and from VirusTotal's own quota, and only ever raised.
- `glorfindel import-hashes` adds downloaded lists to a local database that counts queries and hits.
- `glorfindel upload` sends one file, only after a person types `upload`.
- Ignored live tests for VirusTotal (`tests/live.rs`).
- Audit fixes: VirusTotal is asked about known files by default; a report with no engine results
  is retried; `check` exits 3 on a detection and prints every copy; new `glorfindel detections`.
- Forge review fixes: lists imported later catch files already checked; CSV import works and
  non-SHA-256 lines are rejected; the upload prompt escapes the file name.
- Local lists are compared before anything is asked, so a new hit uses no request.
