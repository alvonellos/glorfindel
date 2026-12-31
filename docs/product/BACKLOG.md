# Glorfindel product backlog

Owner: Product Owner role. Date: 2026-12-31. Order = priority. "Done when" is the acceptance test.
Every item also needs: tests (at least one test line per code line), docs, changelog entry, green CI.

## Release 0.1: one Windows computer, end to end

| # | Item | Done when | Status 2026-12-31 |
|---|------|-----------|--------|
| 1 | Get the code on GitHub with CI gates and automatic merge | A PR with a failing test cannot merge; a green one merges itself; a tagged build exists | Core thread. Push blocked by a plugin hook |
| 2 | Scan and hash, running and startup programs first | On a real Windows PC, running programs are hashed before anything else; stopping and restarting loses nothing | Built on Linux; not run on real Windows |
| 3 | Store the VirusTotal key and look up hashes only | Key is entered once, kept in the OS credential store, absent from repo, logs and binary; a test proves only hashes leave | Lookup crate built; never run against the live service |
| 4 | Other sources: CIRCL hashlookup, NSRL, MalwareBazaar, ClamAV | Each verdict names its source; a known hash uses no VirusTotal quota; limits come from a config file | Built except licence check for ClamAV data |
| 5 | Terminal interface on real data | A first-time user can set the key, scan, and name the bad files without reading docs | Sample data only; API wiring in progress |
| 6 | After-actions and quarantine with confirmation | Nothing moves without a confirm that lists the paths; hash is rechecked first; restore returns the file intact; every action is in the ledger | Built, not wired in |
| 7 | System checks report (browsers, startup, scheduled tasks, firewall, power), read only | One screen lists findings and also what was NOT checked | Crate built, not wired in; no screen; Safari and some Firefox checks missing |
| 8 | Real Windows acceptance run and detection test in a VM | EICAR and samples in a private VM are flagged; a full drive scan finishes; speed recorded | Nobody owns this |

## Release 0.2: five computers

| # | Item | Done when |
|---|------|-----------|
| 9 | Enrol computers, signed messages, heartbeat, server election | 1 to 5 nodes survive split, crash and forged-message tests; there are never two servers |
| 10 | Shared lookups; only the server calls VirusTotal | A file hashed on one node is not looked up again by another; the quota survives a server change |
| 11 | Database export (SMB share or FTP) | Export restores to an identical index; plain FTP shows a warning |
| 12 | Encryption and signed epochs (Merkle root per sealed epoch) | Altering any past record is detected |

## Later

13 Linux, then Mac. 14 Remediation tool (aragorn), including browser clean-up, Browser Guard install and hardening, with undo.
15 Power plan change (writing, not just reading). 16 Logging network traffic over time. 17 Marker on each drive for what was scanned.
18 Database sharding. 19 Public herd database. 20 Proof of Health on Solana (rename the abbreviation: PoH means Proof of History there). 21 Hosting.

## Asked for, but nobody is building it

- Item 8: the run on real Windows. It is the biggest risk to 0.1.
- Entering the API key from the interface (only a command line path is planned).
- Choosing which folders are scanned first from the interface (config only).
- "Strange redirects" in browsers: not confirmed as covered by the checks crate.
- Items 14 to 21.

## Requests that conflict, and the choice made (all easy to change)

| Conflict | Choice |
|---|---|
| Upload unknown files vs hashes only | Hashes sent automatically; a file is uploaded only by hand on the server, with consent |
| Embed the API key in the build vs store it securely | OS credential store, never in the build |
| Server keeps the full database vs shard it across nodes | Full copy on the server until it no longer fits |
| Longest uptime leads vs faster computer wins a deadlock | Uptime stands for election, speed breaks ties, the extra vote belongs to one named computer |
| Auto-tick bad files vs never remove by surprise | Pre-ticked, but nothing moves without confirmation |
| Glorfindel renamed to aragorn or gollum | One program; the file name sets the mode: glorfindel scans, aragorn fixes, smeagol cleans browsers |
| NSRL shown as "known good" vs NSRL also lists hacking tools | alvonellos keeps hacking tools out of the database; status shows NO DETECTIONS with the check date (CLEAN is an open question for alvonellos) |
| Five computers are central vs ship soon | 0.1 is one computer; network work continues but does not hold 0.1 |
| Public database vs VirusTotal terms | No VirusTotal data in anything public |
| Abuse-material hash sets | Excluded: legally restricted and they do not detect malware |

## Decisions from alvonellos, 2026-12-31 (later messages)

- Two passes: scan, then remediate. Renaming the program changes its mode. A rename only picks the mode; it never skips confirmation.
- Remediation is driven by rules in the database (score above n, then do x). Flags can be set from CLI, TUI or a database editor.
- Extra vote goes to the server when the number of computers is even. It stays pinned to one named computer so a split cannot make two servers.
- A lone computer keeps scanning and heartbeating, and pairs when another appears.
- Random keys and ephemeral certificates, PGP authentication, timestamping, sharding. Chain keys later.
- First pass: hotlist folders and recently changed files; system files are left for a later full pass (they can still be tampered with).
- Automated tests on Windows, Linux and Mac, against a mock server and the live service.
- Daemon with its own ledger for logs and telemetry (0.2).
- All platforms eventually; all definition sources whose licences allow it. Abuse-material sets were only an example and stay out.
- Folder markers (Merkle of hashes) are a hint only: malware can forge a file on disk.
- Old "no detections" answers are checked again after a set age (found by the audit).
