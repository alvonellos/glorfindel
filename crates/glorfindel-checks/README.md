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

## From the main program

    glorfindel audit [--json] [--known-bad ids.txt]   # read only
    glorfindel browser-guard                          # show what would change
    glorfindel browser-guard --apply | --undo         # needs administrator rights
    glorfindel scan --boost                           # Windows: High performance while scanning

## Malwarebytes Browser Guard by policy

| Browser | Windows | Linux | macOS without device management |
|---|---|---|---|
| Chrome, Brave | forced by registry policy | forced by policy file (Chromium too) | browser asks the person to enable it |
| Edge | forced by registry policy | forced by policy file | browser asks the person to enable it |
| Firefox | installed by registry policy | forced by `policies.json` | forced by `policies.json` inside the app; a Firefox update may remove it |
| Safari | | | by hand from the Mac App Store |
| Opera | by hand | by hand | by hand |

`--undo` removes only what `--apply` added. None of the policy routes has been tried on a real browser yet.
On macOS under `sudo` the home folder may be root's, so run it as the person who uses the browser.

## What it does not do

- Never opens passwords, cookies or browsing history.
- Safari's search engine is not read, and its home page needs Full Disk Access.
- COM-handler scheduled tasks have no command line and are not graded.
- Firefox `distribution/policies.json` is not audited.
- macOS connection listing is not implemented.
- Windows 11 "power mode" and Battery saver are not changed, only the classic power plan.
- Ships no block list. Pass known-bad extension ids with `--known-bad`.
- Secret scrubbing is a best effort; treat saved reports as private.

## Testing

The Windows queries parse under PowerShell 7 and the crate type-checks for Windows.
They have **not** been run on a real Windows machine: `tests/windows_live.rs` does that
and needs a Windows CI runner or a local `cargo test`.
