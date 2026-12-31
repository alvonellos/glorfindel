# Changelog

## 0.1.0 (2026-12-31)

- HTTP API under `/v1`, event WebSocket, JSON-lines socket, typed client.
- `Backend` trait and `MemoryBackend`.
- Loopback-only servers with a bearer token and browser-request refusal.
- `glorfindel-server`: the API on the real scan engine.
- Detections and quota routes, source opinions and computer on each file.
- After review: connection limits and deadlines, atomic token creation, scan
  history eviction, forward-compatible events, `api_version`.
- Pause and resume, dates, counts and virus names on files, detections,
  quarantine and checklist routes.
- `flagged` is null instead of 0 when nothing is known; the `known_good`
  verdict is removed, because no source proves a file safe.
- Quarantine follows `glorfindel remediate`: `recover` needs confirmation, a
  file that is gone or changed is not offered, and it is not listed again
  unless the same file is back.
