//! The real loop, driven by a scripted keyboard and an in-memory terminal.

mod common;

use std::collections::VecDeque;
use std::io;
use std::time::Duration;

use common::*;
use glorfindel_tui::app::{App, Screen};
use glorfindel_tui::event_loop::run;
use glorfindel_tui::model::ScanPhase;
use glorfindel_tui::source::{DataSource, SampleSource};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};

fn key(code: KeyCode) -> Event {
    Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn terminal() -> Terminal<TestBackend> {
    Terminal::new(TestBackend::new(80, 24)).expect("test backend")
}

/// Plays `script`, then quits, so a broken script cannot hang the test.
fn play<S: DataSource>(app: &mut App<S>, script: Vec<Event>) -> io::Result<()> {
    let mut script: VecDeque<Event> = script.into();
    run(&mut terminal(), app, Duration::from_secs(60), move |_| {
        Ok(Some(
            script
                .pop_front()
                .unwrap_or_else(|| key(KeyCode::Char('q'))),
        ))
    })
}

#[test]
fn scripted_keys_drive_the_app() {
    let mut app = App::new(SampleSource::new());
    play(&mut app, vec![key(KeyCode::Char('4'))]).unwrap();
    assert_eq!(app.screen, Screen::Computers);
    assert!(app.quit);
}

#[test]
fn resize_and_focus_events_are_harmless() {
    let mut app = done_app();
    play(
        &mut app,
        vec![Event::Resize(10, 10), Event::FocusLost, Event::FocusGained],
    )
    .unwrap();
    assert_eq!(app.screen, Screen::Scan);
}

#[test]
fn an_input_error_stops_the_loop_and_is_returned() {
    let mut app = done_app();
    let err = run(&mut terminal(), &mut app, Duration::from_secs(1), |_| {
        Err(io::Error::other("gone"))
    })
    .unwrap_err();
    assert_eq!(err.to_string(), "gone");
    assert!(!app.quit);
}

#[test]
fn the_clock_advances_the_scan_without_any_input() {
    let mut app = App::new(SampleSource::new());
    app.source.start_scan("/").unwrap();
    let mut waits = 0;
    run(&mut terminal(), &mut app, Duration::ZERO, |wait| {
        assert_eq!(wait, Duration::ZERO);
        waits += 1;
        Ok((waits > 30).then(|| key(KeyCode::Char('q'))))
    })
    .unwrap();
    assert_eq!(app.source.scan().phase, ScanPhase::Done);
    assert!(app.message.contains("Scan finished"));
}

#[test]
fn an_already_quit_app_draws_nothing_and_reads_nothing() {
    let mut app = done_app();
    app.quit = true;
    run(&mut terminal(), &mut app, Duration::from_secs(1), |_| {
        panic!("must not read")
    })
    .unwrap();
}
