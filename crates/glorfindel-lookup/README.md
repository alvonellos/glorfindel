# glorfindel-lookup

Hash-only reputation lookups. File contents never leave the machine.

| Source | Needs | What a hit means |
|---|---|---|
| NSRL (offline RDSv3 SQLite) | download from NIST | known software |
| CIRCL hashlookup | nothing | known software (or flagged malicious) |
| MalwareBazaar | free Auth-Key, fair use | malware |
| VirusTotal v3 | free key, 4/min and 500/day, personal use | engine votes |
| ClamAV (`clamscan`, local) | install ClamAV | signature match on the file |

```sh
cargo run -p glorfindel-lookup -- set-key virustotal   # prompts, no echo
cargo run -p glorfindel-lookup -- check <sha256>
```

Rules:
- "Not found" is `Unknown`, never clean. An incomplete report (rate limit, outage) should be retried.
- Only executables and scripts are sent to remote sources.
- Keys live in the OS credential store, never in files.
- Every request is logged; quota counters survive restarts. Settings: `lookup.example.toml`.

## Use with the core scanner

`core_bridge` records each request and opinion in the ledger:

```rust,ignore
let store = Arc::new(Mutex::new(Store::open(data_dir)?));
let engine = Engine::new(Default::default())
    .with_log(LedgerJournal::new(store.clone(), RequestLog::open(&log_path)?))
    .with_source(Circl::new(Http::new(Circl::URL)?), Some(limiter));
resolve_pending(&store, &engine, 100)?; // secrets are never included
```

Limits: the quota file assumes one scanner process per data folder.
