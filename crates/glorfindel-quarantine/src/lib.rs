//! Flag bad files, then quarantine, restore or permanently delete them.
//!
//! 2026-12-31, Claude (for alvonellos). Design rules, and why they exist:
//!
//! * A bad verdict ticks the box by itself, but nothing moves without a
//!   [`Confirmation`]. One false positive on a system file can stop a machine
//!   from booting.
//! * Quarantine is the default and can be undone. [`Engine::purge`] is separate
//!   and only works on files that are already in quarantine.
//! * Operating system directories are refused (see [`Protection`]), and so is
//!   any file signed by Microsoft as part of Windows or by Apple (see
//!   [`TrustCheck`]).
//! * The file is renamed first and hashed second, so the bytes that were
//!   checked are the bytes that get removed.
//! * Every action is written to the [`AuditLog`] before it happens. If the log
//!   cannot be written, the action does not happen.
//!
//! ```
//! use glorfindel_quarantine::*;
//! # fn main() -> Result<(), Error> {
//! let dir = tempfile::tempdir()?;
//! let file = dir.path().join("evil.sh");
//! std::fs::write(&file, b"harmless test bytes")?;
//!
//! let store = Store::open_in_memory()?;
//! let finding = Finding::new(&file, sha256_file(&file)?, Verdict::Bad, "demo", "test");
//! let id = store.flag(&finding)?.expect("bad files are flagged");
//! assert!(store.get(id)?.selected, "the box is ticked automatically");
//!
//! let audit = JsonlAudit::new(dir.path().join("audit.jsonl"));
//! let engine = Engine::new(&store, dir.path().join("vault"), Protection::none(), &audit)?;
//! engine.quarantine(id, &Confirmation::by_user([id]))?;
//! assert!(!file.exists());
//! engine.restore(id, &Confirmation::by_user([id]))?;
//! assert_eq!(std::fs::read(&file)?, b"harmless test bytes");
//! # Ok(())
//! # }
//! ```

mod audit;
mod engine;
mod model;
mod protect;
mod store;
mod trust;
mod vault;

pub use audit::{Action, AuditEvent, AuditLog, JsonlAudit};
pub use engine::{Confirmation, Engine, Outcome, Policy};
pub use model::{Error, Finding, Item, State, Verdict};
pub use protect::{Platform, Protection};
pub use store::Store;
pub use trust::{SystemTrust, TrustCheck};
pub use vault::sha256_file;
