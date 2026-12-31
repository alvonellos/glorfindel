//! The loop that ties input, the clock and drawing together.
//!
//! 2026-12-31 Claude (for alvonellos): input is passed in as a function so the loop
//! can be tested without a real terminal.

use std::io;
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::Backend;
use ratatui::crossterm::event::Event;

use crate::app::App;
use crate::source::DataSource;
use crate::ui;

/// Draws, waits for input or the next tick, and repeats until the person quits.
///
/// `next_event` waits at most the given time and returns `None` if nothing came.
///
/// ```
/// use glorfindel_tui::{app::App, event_loop::run, source::SampleSource};
/// use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
/// use ratatui::{backend::TestBackend, Terminal};
/// let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
/// let mut app = App::new(SampleSource::new());
/// let q = Event::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
/// run(&mut term, &mut app, std::time::Duration::from_millis(250), |_| Ok(Some(q.clone()))).unwrap();
/// assert!(app.quit);
/// ```
pub fn run<B, S, E>(
    terminal: &mut Terminal<B>,
    app: &mut App<S>,
    tick: Duration,
    mut next_event: E,
) -> io::Result<()>
where
    B: Backend,
    B::Error: std::error::Error + Send + Sync + 'static,
    S: DataSource,
    E: FnMut(Duration) -> io::Result<Option<Event>>,
{
    let mut last = Instant::now();
    while !app.quit {
        terminal
            .draw(|f| ui::draw(f, app))
            .map_err(io::Error::other)?;
        if let Some(Event::Key(key)) = next_event(tick.saturating_sub(last.elapsed()))? {
            app.on_key(key);
        }
        if last.elapsed() >= tick {
            app.tick();
            last = Instant::now();
        }
    }
    Ok(())
}
