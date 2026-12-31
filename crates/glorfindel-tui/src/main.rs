//! The only code that touches a real terminal.

use std::io;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use glorfindel_api::Token;
use glorfindel_tui::app::App;
use glorfindel_tui::cli::{self, Options};
use glorfindel_tui::mock::MockServer;
use glorfindel_tui::remote::ApiSource;
use glorfindel_tui::source::{DataSource, SampleSource};
use glorfindel_tui::stats::SysMonitor;
use glorfindel_tui::ticks::DbTicks;
use glorfindel_tui::{event_loop, ui};
use ratatui::crossterm::event::{self, Event};

const TICK: Duration = Duration::from_millis(250);

/// Waits up to `wait` for the next terminal event.
fn poll(wait: Duration) -> io::Result<Option<Event>> {
    if event::poll(wait)? {
        event::read().map(Some)
    } else {
        Ok(None)
    }
}

fn show<S: DataSource>(mut app: App<S>, once: bool) -> io::Result<()> {
    app.monitor = Some(Box::new(SysMonitor::new()));
    if once {
        // Give a network source a moment to answer.
        let start = Instant::now();
        loop {
            app.tick();
            if app.source.files_note().is_none() || start.elapsed() > Duration::from_secs(2) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        print!("{}", ui::render_to_string(&mut app, 100, 30));
        return Ok(());
    }
    // init() also restores the terminal if the program panics.
    let mut terminal = ratatui::init();
    let result = event_loop::run(&mut terminal, &mut app, TICK, poll);
    ratatui::restore();
    result
}

fn start(o: Options) -> Result<(), String> {
    let shown = if o.mock {
        // The server must outlive the interface that talks to it.
        let server = MockServer::start().map_err(|e| e.to_string())?;
        let source =
            ApiSource::connect(server.addr, server.token.clone()).map_err(|e| e.to_string())?;
        show(App::new(source), o.once)
    } else if o.demo {
        let source = if o.once {
            SampleSource::finished()
        } else {
            SampleSource::new()
        };
        show(App::new(source), o.once)
    } else {
        let path = o
            .token_file
            .or_else(cli::default_token_file)
            .ok_or("no home folder found, use --token-file")?;
        let token = Token::load(&path).map_err(|e| {
            format!("cannot read {}: {e}\nStart glorfindel-server first, or use --demo for sample data.", path.display())
        })?;
        let source = ApiSource::connect(o.addr, token).map_err(|e| e.to_string())?;
        let mut app = App::new(source);
        let db = path.with_file_name("remediation.sqlite");
        app.ticks = Box::new(DbTicks::open(&db)?);
        show(app, o.once)
    };
    shown.map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    let options = match cli::parse(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("glorfindel-tui: {e}\n{}", cli::USAGE);
            return ExitCode::from(2);
        }
    };
    if options.help {
        println!("{}", cli::USAGE);
        return ExitCode::SUCCESS;
    }
    match start(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("glorfindel-tui: {e}");
            ExitCode::FAILURE
        }
    }
}
