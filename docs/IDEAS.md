# Ideas

Not promised, and not designed in detail. What is being built is in the
[backlog](product/BACKLOG.md). Written 2026-12-31.

## Proof of health

A computer could show others that it was scanned completely, with what result, and that
a group of computers agrees. Each sealed epoch already has a Merkle root to build on.

- Each computer signs its own epoch roots with its own key.
- Hash named fields in a fixed order. Never combine hashes with XOR, which lets different
  contents cancel out.
- Publish only roots. Paths and file names stay at home.
- It proves what was recorded and when. It can't prove that a computer is clean.
- It needs another short name: on Solana, "PoH" already means proof of history.

A wallet for each computer on Solana could carry this later. One root a day costs almost
nothing. Storing every hash on a chain would cost a fortune and can't be undone.

## A public malware database

Anyone could check a file against it, and nobody could quietly change it. It must only
hold data whose licence allows that, so no VirusTotal results. Epoch files signed by
several keys could be published as release downloads.

## Scanning

- A target to measure against: a million files in under 30 minutes on an older
  four-core laptop with 8 GB of memory.
- "Seen before" as its own state between known and unknown. It never means safe.
- Similar files by SSDEEP as a clue that leads a person to look, never as a verdict.
- Computers that compare ledgers and report a file that only one of them has.
- Local YARA rules, before any allowance is spent.
- Removing records nobody asks for any more from the search index. The ledger keeps them.

## The system around the files

- Browser clean-up: search settings, extensions, redirects and notifications, with undo.
- Watching network connections over time, not only at one moment.
- A list of things to do after an infection, ticked off one by one.

## Running it somewhere

A main server on Heroku would need Postgres, because Heroku deletes local files at least
daily. A small virtual server with its own disk fits a ledger better. Neither is needed
while all computers are on one network.
