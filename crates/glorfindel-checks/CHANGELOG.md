# Changelog

## 0.1.0, 2026-12-31 (Claude, for alvonellos)

- Browser checks: search engine, home and startup pages, proxy, extensions, Windows policies, hosts file.
- Startup checks: Run keys, Winlogon, IFEO, startup folders, tasks, services, WMI consumers; cron, systemd, autostart; LaunchAgents and LaunchDaemons.
- Firewall profiles, listening and outgoing sockets, Windows firewall log totals.
- Power plan check, with switch and restore.
- Secret scrubbing of everything recorded.

## 0.1.1, 2026-12-31 (Claude, for alvonellos)

- Fixed secrets surviving redaction (prefixed flags, Bearer headers, environment names, positional and quoted passwords).
- System commands now give up after 120 seconds.
- Added remote access tool detection, DNS checks, Safari extensions, Firefox default search and `user.js`.
- Added Browser Guard install by policy with undo, and `scan --boost`.
- Wired in as `glorfindel audit` and `glorfindel browser-guard`.
- Fixed: quoted passwords containing `;`, `&`, `#` or spaces were only partly hidden.
- Fixed: a crash could record somebody else's browser policy as ours, for undo to remove.
