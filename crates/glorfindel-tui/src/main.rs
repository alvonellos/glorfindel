//! The only code that touches a real terminal.

use std::io;
use std::process::ExitCode;
use std::time::Duration;

use glorfindel_tui::app::App;
use glorfindel_tui::source::SampleSource;
use glorfindel_tui::{event_loop, ui};
use ratatui::crossterm::event::{self, Event};

const TICK: Duration = Duration::from_millis(250);
const USAGE: &str =
    "usage: glorfindel-tui [--once]\n  --once  print one frame of sample data and exit";

/// Waits up to `wait` for the next terminal event.
fn poll(wait: Duration) -> io::Result<Option<Event>> {
    if event::poll(wait)? {
        event::read().map(Some)
    } else {
        Ok(None)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => {
            // init() also restores the terminal if the program panics.
            let mut terminal = ratatui::init();
            let result = event_loop::run(
                &mut terminal,
                &mut App::new(SampleSource::new()),
                TICK,
                poll,
            );
            ratatui::restore();
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("glorfindel-tui: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        ["--once"] => {
            let mut app = App::new(SampleSource::finished());
            print!("{}", ui::render_to_string(&mut app, 100, 30));
            ExitCode::SUCCESS
        }
        ["--help" | "-h"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
