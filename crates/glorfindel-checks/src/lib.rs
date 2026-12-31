//! System checks for glorfindel: browsers, startup items, firewall and power plan.
//!
//! 2026-12-31 (Claude, for alvonellos). Design rules, and why:
//! * Parsers are pure functions over text, so Windows and macOS logic is testable on Linux CI.
//! * Checks are read-only. Only [`power`] and [`guard`] change anything, and both can undo it.
//! * Passwords, cookies and browsing history are never opened.
//! * Anything that needs a human ends up in the after-action list ([`report::Report`]).
//!
//! ```
//! use glorfindel_checks::report::{Finding, Report, Severity};
//! let mut report = Report::default();
//! report.push(Finding::new("demo", Severity::Warn, "hosts", "google.com is redirected")
//!     .action("Remove the line from the hosts file"));
//! assert_eq!(report.after_actions().len(), 1);
//! ```
pub mod browsers;
pub mod collect;
pub mod dns;
pub mod firewall;
pub mod guard;
pub mod power;
pub mod redact;
pub mod remote;
pub mod report;
pub mod runner;
pub mod startup;
