# glorfindel-tui

The terminal interface. It talks to `glorfindel-server` on the same computer.

```sh
cargo run -p glorfindel-server          # in one terminal
cargo run -p glorfindel-tui             # in another
cargo run -p glorfindel-tui -- --demo   # sample data, no server needed
cargo test -p glorfindel-tui
cargo run -p glorfindel-tui --example screens > s.html   # main screens in colour
```

Today the server cannot list findings by verdict and does not run hash lookups
yet, so the interface says findings are unavailable instead of showing none.

| Key | Does |
|---|---|
| `1`-`5`, Tab | change screen |
| `s` / `x` | start / cancel a scan |
| `/` | search by path or SHA-256 |
| `j` `k` `g` `G` | move |
| Enter / Esc | details / back |
| `f` | filter files by verdict |
| Space | tick off an after-action |
| `q`, Ctrl-C | quit |

## Data

Screens read `source::DataSource`. `remote::ApiSource` implements it over the
API on a background thread; `source::SampleSource` is the demo.

Screen design: [docs/journeys.md](docs/journeys.md).

## Dashboard

`cargo run -p glorfindel-tui -- --mock` runs against a pretend server. `--demo` uses sample data.
Keys: s scan, p pause, x cancel, Space tick, Enter details, f/F/Esc filter, ? help, q quit.
