# Screen journeys

2026-12-31, Claude for alvonellos. Mapped with the agentic-council journey-mapping method.
These are design assumptions, not user research.

**Who:** the owner of up to five computers, worried that one of them may be infected.
**Job:** find out what is bad and what to do about it.
**Arrives:** anxious, or checking routinely.

## Main path

| Step | Screen | Person does | Interface answers | Feels |
|---|---|---|---|---|
| 1 | Scan | opens the program | says nothing has run, "Press s" | unsure |
| 2 | Scan | `s`, types a folder, Enter | progress, current file, live counts | reassured |
| 3 | Scan | waits, or changes screen | scan continues; counts grow | neutral |
| 4 | Files | `2` | worst verdicts first | alert |
| 5 | Files | Enter | path, hash, engines, source, computer | informed |
| 6 | Actions | `5`, Space | checklist, ticks off | in control |

## Other paths

- Look something up: `/` from anywhere, type part of a path or hash.
- Check the group: `4` shows each computer, which leads, and which is offline.
- Stop a scan: `x` then `y`. Results are then marked incomplete.
- Power use: number keys, `j`/`k`, `g`/`G`, `f` to filter.

## Failure and empty states

| Situation | What is shown |
|---|---|
| No scan yet | how to start one |
| Search finds nothing | "says nothing about whether it is safe" |
| Scan finds nothing to act on | "does not prove the computer is safe" |
| Quota used up | files stay PENDING, with an action to come back |
| Lookup failed | ERROR, with an action to retry |
| Computer offline | OFFLINE in the list |
| No leader | header says `leader: none` |
| Terminal too small | the size needed |

## Friction, and how it is handled

- "Not found" reads like "fine": it has its own colour and label, and there is no "clean" verdict.
- Malware names that disguise themselves: shown as code points, marked `!`, warned in details.
- Accidental cancel: needs `y`.
- Colour blindness: every state has a text label.
- Windows key release events would double every key: ignored.

## Delight

- The action list writes itself from the results, in the order to do them.

## Not designed yet

- Mouse support, and choosing a folder from a list instead of typing it.
- A loading or "leader unreachable" state, needed once the API is connected.
- Browser, startup-item and firewall findings from the other checks.
