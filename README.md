# Glorfindel

[![CI](https://github.com/alvonellos/glorfindel/actions/workflows/ci.yml/badge.svg)](https://github.com/alvonellos/glorfindel/actions/workflows/ci.yml)

Glorfindel hashes the files on your computers, looks the hashes up at several
malware databases, and keeps everything it learns in a history that shows when
someone tampers with it. No single company or person decides what counts as
malware: every verdict names its source, and disagreement is shown, not hidden.

> **Status: 0.1 is in development.** It is tested automatically on Windows, Linux
> and macOS, but has not been proven on a real infected computer. Keep your
> normal antivirus on.

## What it does

- **Scans in order of risk.** Running programs first, then startup items and
  desktop shortcuts, then the folders you choose, then everything else. An
  interrupted scan continues where it stopped.
- **Reads each file once** for SHA-256, SHA-1, MD5, SSDEEP and its real type.
  Any one hash finds all the others.
- **Asks outside sources about hashes only**: VirusTotal, MalwareBazaar, CIRCL
  hashlookup, NSRL, and ClamAV on your own computer. Files that seem to hold
  passwords or keys are left out.
- **Never says "clean".** New malware has no detections either, so the answer is
  "no detections" with the date, and it is asked again later.
- **Checks the system**: browsers, startup items, scheduled tasks, firewall, DNS,
  remote access tools and the power plan.
- **Moves nothing by surprise.** Suspicious files can be quarantined and restored,
  after you confirm which ones.

## Try it

You need [Rust](https://rustup.rs) 1.95 or newer and a C compiler.

```console
$ cargo build --release
$ target/release/glorfindel scan ~/Downloads
$ target/release/glorfindel status
$ target/release/glorfindel set-key        # your free VirusTotal key, stored by the system
$ target/release/glorfindel check          # looks up hashes, sends no files
$ target/release/glorfindel scan ~/Downloads --markers   # leave a note in each folder
$ target/release/glorfindel --help
```

Without a folder, `scan` covers the whole computer. Run it as administrator to
reach every file; what it can't read is counted and listed, never skipped quietly.

VirusTotal's free key allows 500 lookups a day and 4 a minute, and not in
commercial products.

## How it is built

| Crate | What it does |
|---|---|
| `glorfindel` | Command line |
| `glorfindel-core` | Hashing, ledger, search index and scan engine |
| `glorfindel-lookup` | Outside sources, rate limits and key storage |
| `glorfindel-checks` | Browser, startup, firewall, DNS and power checks |
| `glorfindel-quarantine` | Flagging, quarantine and restore |
| `glorfindel-export` | Database copies to SMB, SFTP or FTPS |
| `glorfindel-net` | Pairing, choosing a server and sharing between computers |
| `glorfindel-api`, `glorfindel-server` | Local HTTP, WebSocket and socket API |
| `glorfindel-tui` | Terminal interface |
| `glorfindel-winfile` | The one Windows call that needs unsafe code |

More: [design](docs/DESIGN.md) · [ideas](docs/IDEAS.md) ·
[state of the work](docs/HANDOFF.md) · [backlog](docs/product/BACKLOG.md) ·
[contributing](CONTRIBUTING.md) · [security](SECURITY.md) · [changes](CHANGELOG.md)

## Licence

Public domain, under the [Unlicense](LICENSE).
