# glorfindel-tui

The terminal interface. It runs on sample data today; nothing is read from disk
or sent anywhere.

```sh
cargo run                              # interactive
cargo run -- --once                    # print one frame
cargo test                             # unit, integration, property, smoke and doc tests
cargo run --example screens > s.html   # main screens with colours
```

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

## Connecting real data

Implement `source::DataSource` for the API client and pass it to `App::new` in
`main.rs`. Every method is called from the draw loop, so fetch on another thread
and return the latest copy.

Screen design: [docs/journeys.md](docs/journeys.md).
