# Design

Why Glorfindel is built the way it is. Decisions by alvonellos unless marked
*(Claude)*, which means a recommendation that can still change. Written 2026-12-31.

## The goal

An antivirus should be distributed. As long as one party controls the definitions,
that party, or anyone who can lean on it, can let malware through. Glorfindel asks
several sources, shows when they disagree, and keeps a record that can't be quietly
rewritten.

## From file to verdict

```text
 discover       hash once          remember              ask               act
 running    ->  fast hash     ->   ledger epoch     ->   own index     ->  list
 startup        SHA-256, SHA-1     (the truth)           server            confirm
 hot folders    MD5, SSDEEP        SQLite index          other computers   quarantine
 the rest       type, secrets?     (rebuilt from it)     outside sources   restore
```

**Fast hash.** BLAKE3 over the size and the first, middle and last 4 KiB. Disks read
4 KiB at a time, so smaller samples would not be faster. It answers "have we probably
seen this file?" and never decides a verdict, because malware can change bytes that
were not sampled.

**Order.** Running programs, startup items and shortcuts, then hot folders, then the
rest. Recently changed files come first within each group.

**What is looked up.** Only programs and scripts, once per content, and only by hash.
Files that seem to hold a password or key are held back and listed. Sending a whole
file takes a person who confirms it for that one file.

**Verdicts.** Known, no detections, not found, suspicious or malicious, each with its
source and date. The worst one counts. Good news expires: "not found" after a day,
"no detections" after a week *(Claude)*.

## The ledger

One append-only history is the single source of truth. Each record's hash covers the
one before it. Files of 64 MiB, called epochs, are sealed when full and never change
again. A seal holds the epoch's Merkle root, and OpenTimestamps can prove when it
existed, at no cost and without publishing any contents.

SQLite holds a copy for searching, with full-text search over paths. It can always be
rebuilt. The ledger is written and synced first, so a crash never leaves it behind.

*(Claude)* The published `ledger-kv` crate keeps every record in memory, too much for
100 million of them, so the ledger is our own code in the same spirit.

Damage is reported and never "repaired" by dropping records. Only a last record that
was really cut short, and that the index never saw, is moved aside.

## Several computers

- One server, chosen by uptime. Only it talks to outside sources. *(Claude)* It needs a
  majority to be the server, so a split network can't have two.
- With an even number of computers, one named computer has a second vote. *(Claude)* It
  must stay the same computer, or both halves of a split could reach a majority.
- One computer alone works, and keeps listening for others.
- *(Claude)* A computer is identified by a key pair it generates. Network addresses can
  be copied, and clock drift changes with temperature, so drift is only a warning sign.
- Every message is signed and encrypted. A computer joins with an invitation.
- The request log is shared, so a new server keeps to the daily allowance.
- Each part of the database is meant to be on two computers, a share of 2/n each. Until
  it is too large for one, the server also keeps all of it.

## Who controls the rules

Design for a later version *(Claude, from alvonellos's principle)*:

- A shared rule needs signatures from several independent keys. An exception that
  *allows* a file needs more of them, because that is how evasion would look.
- Every change stays in the public history.
- Votes belong to trusted keys, never to a count of computers. Anyone can start a
  thousand computers.

## Acting on what was found

Scanning and removing are separate passes. The program's file name can choose which one
it starts in. A name only chooses the screen: nothing moves until a person confirms the
listed files. Quarantine checks the hash again first, refuses files signed as part of the
operating system, and can restore every file.

A rule such as "above this score, quarantine" can tick files by itself. It ships turned
off, and ticking is not confirming.

*(Claude)* The score is a sum anyone can check: 60 for each source that calls the file
malware, 25 for each with doubts, 20 for a program with a harmless-looking name, 10 if it
runs or starts by itself, and 10 if it changed in the 30 days before it was recorded. It
stops at 100. Nothing lowers it, so no source can whitelist what another one found, and
without any detection it is 0. The rule is in the remediation database, for the command
line and the server alike, and every change of it is noted in the ledger. A file that a
person unticked is not ticked again by the rule.

## Folder markers

*(alvonellos)* A hidden file, `.glorfindel`, in each folder shows on the drive itself
what has been scanned. Its root covers the hashes of the folder's files and the roots of
its subfolders, so one changed file shows in every folder above it.

*(Claude)* It is a hint and nothing more:

- Malware can write a marker too, so no file is ever skipped because of one. `markers
  check` compares them with the ledger, which decides.
- Scanning promises only to read. Markers are written only with `scan --markers`, and
  not in system folders, Git's folders or signed Mac programs.
- A marker covers what the ledger recorded. Folders that could not be opened or were
  excluded are not in it.
- In a folder that is synchronised or tracked by Git, a marker is one more new file
  there. `glorfindel markers remove` takes them all out.

## Secrets

The VirusTotal key is entered once and kept in the system's credential store. It is never
in the code, the build or the ledger: anything in a program can be read out of it, even
when it is encrypted there. The repository's own key is used only by the live test on
`main`, which pull requests can't reach.

## Terms that shape the design

- VirusTotal's free key: 500 lookups a day, 4 a minute, not for commercial products, and
  its results may not go into a public database. Every verdict records its licence, so
  that such results can be kept out.
- NSRL and CIRCL list *known* files, including hacking tools. Known does not mean good.
