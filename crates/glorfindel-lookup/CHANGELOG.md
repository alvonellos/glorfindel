# Changelog

## 0.1.0 (2026-12-31)
- First version: VirusTotal, MalwareBazaar, CIRCL, NSRL and ClamAV sources, persistent
  rate limiting, request log, OS credential store, `set-key` and `check` commands.
- `glorfindel check` and `glorfindel set-key` call these lookups; `setup::build` assembles the sources.
