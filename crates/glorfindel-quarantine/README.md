# glorfindel-quarantine

Flags bad files, then quarantines, restores or purges them. Added 2026-12-31 (Claude, for alvonellos).

## For a user interface

```rust
let store = Store::open(&data_dir.join("remediation.sqlite"))?;   // not index.sqlite
let audit = JsonlAudit::new(data_dir.join("remediation.jsonl"));
let engine = Engine::new(&store, data_dir.join("vault"), Protection::system(), &audit)?;
engine.recover()?;                        // once, at start-up
store.flag(&finding)?;                    // Bad ticks the box, Suspicious does not
store.list()?;                            // every row, for the table
store.set_selected(id, false)?;           // the tick box
let shown = store.pending()?;             // list these in the confirm dialog
let ok = Confirmation::by_user(shown.iter().map(|i| i.id));
engine.quarantine_selected(&ok)?;         // per-item results
engine.restore(id, &Confirmation::by_user([id]))?;
engine.purge(id, &Confirmation::by_user([id]))?;   // permanent, ask separately
```

## Limits

* OS folders are refused by path. On Windows and macOS, files signed as part of
  the operating system are refused anywhere. Linux has no per-file signatures.
* If the signature tool cannot answer, the file is not moved.
* The signature check has not run on a real Windows or macOS machine yet.
* A restored file keeps its permissions and modified time, but not its owner,
  Windows access list, alternate data streams or extended attributes.
* Other hard links to a quarantined file stay where they are.
* A program that is running can block removal on Windows. The item stays
  flagged with the error; stop the process and retry.
* `recover` repairs interrupted quarantines. An interrupted restore is finished by
  restoring again. An interrupted purge is finished by purging again.
* The vault XOR disarms files. It is not encryption.
