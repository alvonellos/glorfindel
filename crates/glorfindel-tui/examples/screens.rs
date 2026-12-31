//! Writes the main screens as one HTML page, colours included, so they can be
//! looked at without a terminal: `cargo run --example screens > screens.html`.

use glorfindel_tui::app::App;
use glorfindel_tui::source::SampleSource;
use glorfindel_tui::stats::SystemStats;
use glorfindel_tui::ui;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Color, Modifier};

fn css(c: Color, fallback: &'static str) -> &'static str {
    match c {
        Color::Red => "#ff6b6b",
        Color::Yellow => "#e5c07b",
        Color::Magenta => "#d38aea",
        Color::Cyan => "#56b6c2",
        Color::Green => "#98c379",
        Color::Blue => "#4f7cc9",
        Color::DarkGray => "#7f848e",
        _ => fallback,
    }
}

fn html(keys: &str) -> String {
    const FG: &str = "#dcdfe4";
    const BG: &str = "#1b1d23";
    let mut app = App::new(SampleSource::finished());
    // Invented readings, so the picture does not describe the build machine.
    app.stats = Some(SystemStats {
        cpu_percent: 23.0,
        mem_used: 4_402_341_478,
        mem_total: 17_179_869_184,
        disk_used: 610 << 30,
        disk_total: 1000 << 30,
        uptime_secs: 356_520,
        received_per_sec: 14_336,
        sent_per_sec: 2_150,
    });
    for c in keys.chars() {
        let code = if c == '\n' {
            KeyCode::Enter
        } else {
            KeyCode::Char(c)
        };
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }
    let mut term = Terminal::new(TestBackend::new(128, 32)).expect("test backend");
    term.draw(|f| ui::draw(f, &app)).expect("draw");
    let buf = term.backend().buffer();
    let mut out = String::from("<pre>");
    for y in 0..32 {
        for x in 0..128 {
            let cell = &buf[(x, y)];
            let (mut fg, mut bg) = (css(cell.fg, FG), css(cell.bg, BG));
            if cell.modifier.contains(Modifier::REVERSED) {
                std::mem::swap(&mut fg, &mut bg);
            }
            let weight = if cell.modifier.contains(Modifier::BOLD) {
                700
            } else {
                400
            };
            let symbol = cell.symbol().replace('&', "&amp;").replace('<', "&lt;");
            out.push_str(&format!(
                "<b style=\"color:{fg};background:{bg};font-weight:{weight}\">{symbol}</b>"
            ));
        }
        out.push('\n');
    }
    out.push_str("</pre>");
    out
}

fn main() {
    println!(
        "<meta charset=utf-8><style>body{{margin:0;padding:14px;background:#0f1014;display:grid;grid-template-columns:auto;gap:14px;width:max-content}}pre{{margin:0;padding:8px;background:#1b1d23;font:13px/1.25 'DejaVu Sans Mono',monospace}}b{{font-style:normal}}</style>"
    );
    for keys in ["j ", "\n"] {
        println!("{}", html(keys));
    }
}
