# State of the work

Read this first when taking over. Update it in the pull request that changes the state.

**Last updated:** 2026-12-31, by Claude.

## Done

- Core, lookups, checks, quarantine, export, network, API, terminal and command line are
  built and work together. All tests pass on GitHub's Windows, Linux and Mac machines.
- `glorfindel remediate`, the name-based mode and the end-to-end tests are combined too.
- Folder markers: `scan --markers`, `markers check` and `markers remove`.
- A rule that ticks suspicious files by score: `remediate rule`, off by default. It can't
  be changed in the terminal interface or the API yet.
- An audit found two lists of faults in the core and others in most crates. The ones
  reported so far are fixed, each with a test.

## In progress

| Work | Branch |
|---|---|
| Everything combined | `integration` |
| Pull requests 1 to 7, each based on the one before | `feat/core` to `feat/command-line` |

`integration` is ahead of those seven: it also has `remediate`, the end-to-end tests
and folder markers, which go to `main` in a pull request of their own afterwards.

## Next

1. Require the CI gate on `main`, then merge pull requests 1 to 7 in order, and then
   `integration`.
2. Run on a real Windows computer and in a virtual machine with test malware, following
   `docs/testing/vm-detection.md`.
3. Run the live VirusTotal test from `main`.
4. Release 0.1.0.
5. Then: a separate activity log, and 0.2 with several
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
