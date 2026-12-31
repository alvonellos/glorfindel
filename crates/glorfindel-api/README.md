# glorfindel-api

The local JSON / HTTP / socket API. Terminal interface and scripts talk to the
scanner through this; computers talk to each other through the network crate.

## Try it

```sh
cargo run --bin glorfindel-api-demo -- ./api.token
curl -H "Authorization: Bearer $(cat api.token)" http://127.0.0.1:7878/v1/nodes
```

The demo uses the in-memory backend, so it scans nothing by itself.

On real data, run `cargo run -p glorfindel-server` instead. It prints the
addresses and the token file.

`flagged` and detections only reflect what outside sources have already said.
None of the verdicts means clean.

Pause holds the scan thread, so scans queued behind a paused one wait. Ticks
change rows only; files move through `POST /v1/quarantine/apply` with
`confirm: true`, which is refused while a scan is running.

A flagged file that has since been removed or replaced is listed as `gone` or
`changed` instead of `flagged`. Moves cut short by a crash stay `in_progress`
until a confirmed `recover` request names every one of them; the server never
repairs them by itself.

## HTTP

See the route table in `src/http.rs` (also in `cargo doc`). Errors are always
`{"error":{"code":"…","message":"…"}}` with a matching status.

## Socket

One JSON object per line on `127.0.0.1:7879`. Authenticate first. See
`src/socket.rs`.

## Wiring in the engine

Implement `Backend`, then call `http::serve` and `socket::serve`.

## Security decisions (2026-12-31)

| Decision | Why |
|---|---|
| Loopback only; other addresses are an error | No TLS, so no network exposure |
| Bearer token on every route but health | Loopback is reachable by any local program |
| Any `Origin` header is refused | Blocks web pages |
| `Host` must be loopback | Blocks DNS rebinding |
| No field for the VirusTotal key | It cannot leak through this API |
| No file upload route | Hashes only |

## Known limits

- Detection events arrive when a scan ends; lookups are not run by the server.
- The VirusTotal limits reported are the free-tier defaults (500 a day, 4 a minute).

- Any program running as you can read the token file.
- Another local program could listen on the port before the scanner starts and
  collect the token from a client. A named pipe or Unix socket would close this.
- On Windows the token file relies on the folder's ACL.
- `MemoryBackend` scan ids and history last only while it runs.

## Tests

`cargo test` runs unit, documentation, integration and smoke tests.
