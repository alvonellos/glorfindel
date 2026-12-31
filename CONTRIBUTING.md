# Contributing

## The rules

1. **At least one line of test for every line of code.** Unit tests beside the
   code, documentation examples on public functions, integration tests in `tests/`.
   Fix a fault by first writing the test that shows it.
2. **Comments say why**, with the date and who decided:
   `NOTE(2026-12-31, Claude): ...`. What the code does should be clear without one.
3. **Nothing private.** No keys, no real user names or paths, no malware. Tests use
   made-up names and the harmless EICAR file.
4. **Never write "clean" or "safe"** about a file.
5. **Events in the ledger are forever.** Add new kinds or fields with a default.
   Never change or reuse an old one.
6. **No unsafe code** outside `glorfindel-winfile`.

## Before you open a pull request

```console
$ cargo fmt --all
$ cargo clippy --workspace --all-targets -- -D warnings
$ cargo test --workspace
$ python3 scripts/test_ratio.py
$ cargo deny --all-features check      # cargo install cargo-deny
```

## How changes get in

- One branch for each piece of work, from `main`: `feat/...`, `fix/...`, `docs/...`.
- Every pull request needs the **CI gate** to pass: lint and tests on Windows,
  Linux and macOS, formatting, documentation, coverage, test ratio and dependencies.
  With automatic merging turned on, it merges by itself once the gate passes.
- Add a line to `CHANGELOG.md`, and update `docs/HANDOFF.md` if the state of the
  work changed.
- The floors in `scripts/minimum-coverage` and `scripts/minimum-test-ratio` only
  go up.

Releases are described in [docs/RELEASING.md](docs/RELEASING.md).
