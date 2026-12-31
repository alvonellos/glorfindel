# glorfindel-checks

Looks at browsers, startup items, the firewall and the power plan, and prints an after-action list.
Windows first, then Linux, then macOS.

    cargo run -p glorfindel-checks                             # after-action list
    cargo run -p glorfindel-checks -- --json                   # every finding
    cargo run -p glorfindel-checks -- --set-high-performance   # the only command that changes anything
    cargo run -p glorfindel-checks -- --restore-power

## Using it from the TUI

`collect::all(&Roots, &SystemRunner, &known_bad_extension_ids)` returns a `Report`.
`Report` serialises with serde; `after_actions()` and `to_markdown()` give the to-do list.
`not_checked` must be shown next to the findings, or a skipped check reads as a clean one.

## What it does not do

- Never opens passwords, cookies or browsing history.
- Safari settings and extensions are not read.
- Firefox's default search engine is stored compressed and is not read.
- COM-handler scheduled tasks have no command line and are not graded.
- Firefox `user.js` and `distribution/policies.json` are not read.
- macOS connection listing is not implemented.
- Ships no block list. Pass known-bad extension ids from the ledger.
- Installing extensions, updating browsers and hardening belong to the later remediation tool.

## Testing

The Windows queries parse under PowerShell 7 and the crate type-checks for Windows.
They have **not** been run on a real Windows machine: `tests/windows_live.rs` does that
and needs a Windows CI runner or a local `cargo test`.
