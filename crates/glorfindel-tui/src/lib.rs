//! Terminal interface for glorfindel.
//!
//! The crate is split so that everything except the event loop in `main.rs`
//! can be tested without a terminal:
//!
//! * [`model`] - what is shown (files, verdicts, computers, quota).
//! * [`source`] - where it comes from. Swap [`source::SampleSource`] for an
//!   API-backed [`source::DataSource`] without touching the screens.
//! * [`app`] - state and key handling.
//! * [`ui`] - drawing.
//! * [`sanitize`] - makes untrusted file names safe to print.
//!
//! ```
//! use glorfindel_tui::{app::App, source::SampleSource, ui};
//! let mut app = App::new(SampleSource::new());
//! let text = ui::render_to_string(&mut app, 100, 30);
//! assert!(text.contains("glorfindel"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod app;
pub mod cli;
pub mod event_loop;
pub mod mock;
pub mod model;
pub mod remote;
pub mod sanitize;
pub mod source;
pub mod stats;
pub mod ticks;
pub mod ui;
