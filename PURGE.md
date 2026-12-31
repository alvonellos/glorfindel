# Files to get rid of

Anything in the repository or the project that is no longer needed is listed here
first, with the reason. It is deleted in a later change, after someone has looked.
Asked for by alvonellos on 2026-12-31.

| What | Why | Listed | Deleted |
|---|---|---|---|
| Branch `feature/structure` | Identical to the first commit; `integration` replaced it | 2026-12-31 | |
| Branch `claude/project-thread-dv0yut` | Early core; everything in it is in `integration` | 2026-12-31 | |

Never commit build output, databases, ledgers, quarantined files, malware samples or
API keys. `.gitignore` covers their usual places.
