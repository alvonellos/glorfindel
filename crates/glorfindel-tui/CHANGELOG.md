# Changelog

## 2026-12-31: dashboard redesign (Claude, after alvonellos's review)

- Home is now three panels: this computer (CPU, memory, disk, uptime), the network, and the scanned files.
- File table: tick box, DIRTY/QUESTIONABLE/NO DETECTIONS, name, reason, hits, seen, computers, last seen, modified,
  virus name, created, accessed. Columns drop as the window narrows.
- No pop-ups. Help, details and the cancel question take their place in the page.
- Space ticks a flagged file; ticks are saved in remediation.sqlite. Nothing is moved.
- p pauses and resumes (the real server cannot pause yet).
- --mock runs a pretend server with invented files.
- Multicast, broadcast and SNMP show "-" until the network layer reports them.

## 0.1.0 - 2026-12-31

Added (Claude, for alvonellos):

- Scan, Files, Search, Computers and Actions screens on sample data.
- File details, verdict filter, help, cancel confirmation.
- Visible escaping of control and bidirectional characters in names.
- Live data from `glorfindel-server`; `--demo` for sample data.
- First-time guidance, a headline after each scan, plainer verdict words
  (from the design review).
- Unit, integration, property, smoke and documentation tests.
