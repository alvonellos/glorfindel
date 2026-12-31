//! Invariants checked over many generated inputs. Seeds are fixed, so a
//! failure reproduces exactly; no extra test dependencies are needed.

mod common;

use common::*;
use glorfindel_tui::app::{App, Mode};
use glorfindel_tui::sanitize::{clean, fit, is_deceptive};
use glorfindel_tui::source::{DataSource, SampleSource};
use glorfindel_tui::ui;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use unicode_width::UnicodeWidthStr;

/// xorshift64: small, deterministic, good enough to pick keys.
struct Rng(u64);

impl Rng {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below as u64) as usize
    }
}

const KEYS: [KeyCode; 30] = [
    KeyCode::Char('1'),
    KeyCode::Char('2'),
    KeyCode::Char('3'),
    KeyCode::Char('4'),
    KeyCode::Char('5'),
    KeyCode::Char('s'),
    KeyCode::Char('x'),
    KeyCode::Char('y'),
    KeyCode::Char('f'),
    KeyCode::Char('j'),
    KeyCode::Char('k'),
    KeyCode::Char('g'),
    KeyCode::Char('G'),
    KeyCode::Char('/'),
    KeyCode::Char('?'),
    KeyCode::Char(' '),
    KeyCode::Char('a'),
    KeyCode::Char('e'),
    KeyCode::Enter,
    KeyCode::Esc,
    KeyCode::Backspace,
    KeyCode::Tab,
    KeyCode::BackTab,
    KeyCode::Up,
    KeyCode::Down,
    KeyCode::Left,
    KeyCode::Right,
    KeyCode::PageUp,
    KeyCode::PageDown,
    KeyCode::End,
];

#[test]
fn random_key_presses_never_break_the_invariants() {
    for seed in 1..=300u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut app = App::new(SampleSource::new());
        let mut trail = Vec::new();
        for _ in 0..200 {
            let code = KEYS[rng.next(KEYS.len())];
            trail.push(code);
            app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
            if rng.next(4) == 0 {
                app.tick();
            }
            assert!(app.selected < app.len().max(1), "seed {seed}: {trail:?}");
            if app.mode == Mode::Detail {
                assert!(app.selected_file().is_some(), "seed {seed}: {trail:?}");
            }
            assert!(app.rows().len() <= app.source.files().len());
        }
        let w = 20 + rng.next(150) as u16;
        let h = 5 + rng.next(50) as u16;
        ui::render_to_string(&mut app, w, h);
    }
}

#[test]
fn no_character_in_unicode_survives_cleaning_as_a_control() {
    for c in (0..=0x10_FFFF).filter_map(char::from_u32) {
        let out = clean(&c.to_string());
        assert!(!is_deceptive(&out), "U+{:04X}", c as u32);
        assert!(!out.chars().any(char::is_control), "U+{:04X}", c as u32);
    }
}

#[test]
fn random_names_always_fit() {
    let alphabet = [
        'a',
        '/',
        '\\',
        '.',
        ' ',
        '\u{4E16}',
        '\u{E9}',
        '\u{301}',
        '\u{202E}',
        '\x1b',
        '\u{1F600}',
    ];
    let mut rng = Rng(0xDEAD_BEEF);
    for _ in 0..3_000 {
        let len = rng.next(60);
        let name: String = (0..len)
            .map(|_| alphabet[rng.next(alphabet.len())])
            .collect();
        let width = rng.next(50);
        let out = fit(&name, width);
        assert!(out.width() <= width, "{name:?} at {width}: {out:?}");
    }
}

#[test]
fn a_million_files_still_draw_quickly() {
    let files = (0..1_000_000)
        .map(|i| {
            record(
                &format!("/d/{i}"),
                glorfindel_tui::model::Verdict::NoDetections,
            )
        })
        .collect();
    let mut app = App::new(Stub::new(files));
    keys(&mut app, "2");
    let start = std::time::Instant::now();
    for _ in 0..5 {
        app.tick();
        keys(&mut app, "j");
        screen(&mut app);
    }
    // Generous, to stay reliable on a loaded CI machine in a debug build.
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}
