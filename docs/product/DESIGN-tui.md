# Terminal interface: first-time user review

Reviewed: crates/glorfindel-tui at 32b1586 (screens and source). Design rule: the screen always answers
"am I in trouble, and what do I press next?"

## Fix before 0.1, in this order

1. **First scan is a dead end.** `s` opens an empty prompt (the root is empty until a scan has run) and Enter answers "Type a folder to scan".
   Offer: `Enter` = quick scan (running and startup programs), or type a folder; prefill the system drive.
2. **Idle screen says nothing** (empty Folder/Now, empty gauge, eight zeros). Replace with a welcome: what it does,
   "Only file fingerprints (hashes) leave this computer", whether a VirusTotal key is set, and "Press s to start".
3. **No headline after a scan.** Put one line above the counts, for example
   `2 files are malware on atlas. Press 2 to see them.` If none: `Nothing flagged. This does not prove the computer is safe.`
4. **Misleading words.** `NOT FOUND` reads as a missing file: use `UNKNOWN`. `KNOWN GOOD` from NSRL: use `KNOWN SOFTWARE`.
   `NOT CHECKED` to `SKIPPED`, `PENDING` to `WAITING`. `leader`/`member` to `server`/blank. Header: `VirusTotal lookups left today: 388 of 500`
   (shorten under 80 columns).
5. **Ticks look like they do something.** On Actions, `[x]` only means "I did this": title it `To do (Space marks done)`.
   Real file selection for quarantine lives on Files, with a different mark, then a confirm listing every path.
6. **Actions should name names:** `Disconnect atlas from the network`, not "affected computers".
7. **Files screen:** add column headings, the engine count (58/72), and explain `!` (`! = disguised name`).
8. **Detail popup:** add one "What to do" line and "Esc closes".
9. **Footer on every screen** shows `1-5 screens` and `s scan`. Help gets a one-line meaning for each verdict.
10. **Mark this computer** on the Computers screen (`(you)`); for offline ones show `-` for files, not `0`.
11. **Real data:** when the API says detections are `unavailable`, show that, never an empty list.

## Later

Enter on a count jumps to Files filtered by it; `Esc` clears the filter and `F` cycles backwards; a setup screen for the
API key (never echoed); a System screen for the checks report; "counting files" state while the total is unknown.

## Keep

Worst-first sorting, text labels as well as colour, escaped file names, middle truncation that keeps the file name,
confirm before cancelling a scan, no "clean" verdict.

## Accept when

Someone who has never seen it can start a scan, say which files are bad and what to do, in under two minutes, without help.

## Layout spec (from alvonellos, 2026-12-31). Replaces the five-tab home screen

Full screen. Top half split in two; bottom half is the file table. Keep the current colors.

```
+- This computer ----------------------++- Network ---------------------------+
| CPU 23%  RAM 4.1/16 GB  Disk 61%     || Server: atlas   You: boreas         |
| Power: Power saver  (! slows scans)  || 4 of 5 online   Found by: multicast |
| Scan: running 41%  312 files/s       || Sent 1.2k hashes  Received 980      |
| VirusTotal left today: 388 of 500    || boreas 31k files  cirdan 12k  ...   |
+--------------------------------------++-------------------------------------+
+- Files: 2 DIRTY, 3 QUESTIONABLE, 48,206 NO DETECT ------------------------------+
| Sel Status        Name             Modified   Seen Hits Nodes Virus name    |
| [x] DIRTY         invoice.pdf.exe  12-30      12-31   3  2    Trojan.Agent  |
| [ ] QUESTIONABLE  svchost.exe      12-29      12-31   1  1    -             |
+-----------------------------------------------------------------------------+
| invoice.pdf.exe  C:\Users\...\Downloads  created 12-30  accessed 12-31      |
| What to do: quarantine (Space selects, m moves after you type yes)          |
+ s scan  p pause  / search  f filter  Enter expand  ? help  q quit ----------+
```

- Status words: DIRTY (malicious), QUESTIONABLE (suspicious, unknown, waiting, error, skipped), NO DETECTIONS
  with the check date (a source knows the hash and reports nothing; not a promise of safety). Unknown is never NO DETECTIONS.
  The exact reason shows in the detail strip. Open with alvonellos: whether to call this CLEAN.
- Columns, dropped from the right as the window narrows: Sel, Status, Name (never dropped), Virus name, Modified,
  Nodes, Hits, Seen (date last seen). Created, accessed and the full path live in the detail strip.
- No pop-ups: details, help and confirmations use the detail strip.
- `[x]` writes the selection to the database. Nothing moves until the person confirms.
- `p` pauses and resumes the scan.
- Minimum 80x24. Below that, stack the panes.
- Discovery method (multicast, broadcast) is shown in Network. SNMP is a later data source for that pane.
- A fake API feeds tests and screenshots.
