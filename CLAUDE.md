# Notes for Claude

Rust workspace: a malware hash scanner. Start with `docs/HANDOFF.md` for the state
of the work and `docs/DESIGN.md` for why things are the way they are. The rules in
`CONTRIBUTING.md` apply to you too.

## Commands

```console
$ cargo test -p glorfindel-core                 # one crate; the whole workspace takes minutes
$ cargo clippy --workspace --all-targets -- -D warnings
$ cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
$ python3 scripts/test_ratio.py
```

The second lint needs `rustup target add x86_64-pc-windows-gnu` and mingw-w64. It
catches most Windows mistakes without a Windows computer.

## Easy to get wrong

- This repository is **public**. Refer to the owner as `alvonellos`. Leave out other
  private projects, personal details and anything from private chats.
- The ledger is written before the index. Never write to the index alone.
- `Ledger::open` must not change files. Only `repair` and `append` do.
- A new `Event` that the index can refuse needs a rule in `Event::validate`.
- `Event::Request` is recorded before a request is sent, never after.
- Contents of files never leave the computer, except through `glorfindel upload`,
  which a person confirms for one file.
- Turn off default features of `postcard`: they pull in a crate with known faults.
- `Cargo.lock` conflicts: take either side and run `cargo metadata`.
