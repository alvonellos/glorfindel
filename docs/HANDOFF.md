# State of the work

Read this first when taking over. Update it in the pull request that changes the state.

**Last updated:** 2026-12-31, by Claude.

## Done

- Core, lookups, checks, quarantine, export, network, API, terminal and command line are
  built and work together on Linux.
- An audit found two lists of faults in the core and others in most crates. The ones
  reported so far are fixed, each with a test.

## In progress

| Work | Branch |
|---|---|
| Everything combined | `integration` |
| `glorfindel remediate`, name-based mode and end-to-end tests | `claude/project-thread-ayoncf` |

## Next

1. Merge the pull requests into `main`, then require the CI gate.
2. Run on a real Windows computer and in a virtual machine with test malware, following
   `docs/testing/vm-detection.md`.
3. Run the live VirusTotal test from `main`.
4. Release 0.1.0.
5. Then: the removal rule, folder markers, a separate activity log, and 0.2 with several
   computers.

## Not proven yet

- Nothing has run on a real Windows computer, only on GitHub's machines.
- Scanning is not fast yet: a GitHub Windows machine with 1.25 million files (157 GiB)
  took 96 minutes the first time and 6 minutes the second.
- No epoch has received a real public timestamp. The format matches the official tool.
- Release signing has never run, because there is no certificate.

## Shelved

- Our own encryption layer and a private blockchain. Established crates are used, and the
  ledger's hash chain covers what a private chain would add.
- Hosting on Heroku.

## Decisions waiting for alvonellos

- Whether a file with nothing reported may be called "clean" on screen. Until then it
  reads NO DETECTIONS.
