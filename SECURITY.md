# Security policy

## Reporting a problem

Please report weaknesses privately through
[GitHub's security advisories](https://github.com/alvonellos/glorfindel/security/advisories/new),
not in a public issue. Say what an attacker could do and how to reproduce it.
Never attach live malware; a SHA-256 is enough.

This is a spare-time project. Expect a first answer within two weeks. Only the
newest version gets fixes.

## What counts

Especially welcome are ways to:

- hide a file from a scan, or make a verdict look better than it is
- change the ledger without `glorfindel verify` noticing
- get a file's contents, a password or an API key into the ledger, a log, a lookup
  or the network
- make Glorfindel move, delete or run something nobody confirmed
- make a computer on the network accept messages or a server it was not paired with

## Known limits

- Someone with administrator rights on a computer can rewrite its ledger and index
  together. Only a copy elsewhere or a public timestamp shows that.
- "No detections" is not a promise. New malware is unknown at first.
- A rootkit that controls the system can hide files from any program running on it.
- Folders and files that can't be read are reported, not examined.
