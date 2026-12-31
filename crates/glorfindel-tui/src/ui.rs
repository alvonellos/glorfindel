//! Drawing. Reads [`App`], never changes its data.
//!
//! 2026-12-31 Claude (for alvonellos): lists draw only the rows that fit, so a frame
//! costs the same with ten files or a million.

use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Gauge, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::app::{App, Mode, Screen};
use crate::model::{FileRecord, ScanPhase, Verdict};
use crate::sanitize::{clean, fit, is_deceptive};
use crate::source::DataSource;

/// Smallest terminal the screens are designed for.
pub const MIN_SIZE: (u16, u16) = (60, 16);

/// Colour for a verdict. Green is reserved for known-good files.
///
/// ```
/// use glorfindel_tui::{model::Verdict, ui::colour};
/// assert_ne!(colour(Verdict::NotFound), colour(Verdict::KnownGood));
/// ```
pub fn colour(v: Verdict) -> Color {
    match v {
        Verdict::Malicious => Color::Red,
        Verdict::Suspicious | Verdict::Error => Color::Yellow,
        Verdict::NotFound | Verdict::Pending => Color::Magenta,
        Verdict::NotChecked => Color::DarkGray,
        Verdict::NoDetections => Color::Cyan,
        Verdict::KnownGood => Color::Green,
    }
}

/// Draws one frame into a string, for tests, screenshots and `--once`.
pub fn render_to_string<S: DataSource>(app: &mut App<S>, width: u16, height: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(width, height)).expect("test backend");
    term.draw(|f| draw(f, app)).expect("draw");
    let buf = term.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

/// Draws the whole interface.
pub fn draw<S: DataSource>(f: &mut Frame, app: &App<S>) {
    let area = f.area();
    if area.width < MIN_SIZE.0 || area.height < MIN_SIZE.1 {
        let text = format!(
            "Terminal too small: {}x{}, need {}x{}. q quits.",
            area.width, area.height, MIN_SIZE.0, MIN_SIZE.1
        );
        f.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), area);
        return;
    }
    let [header, tabs, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .areas(area);
    draw_header(f, app, header);
    draw_tabs(f, app, tabs);
    match app.screen {
        Screen::Scan => draw_scan(f, app, body),
        Screen::Files => draw_files(f, app, body),
        Screen::Search => draw_search(f, app, body),
        Screen::Computers => draw_nodes(f, app, body),
        Screen::Actions => draw_actions(f, app, body),
    }
    draw_footer(f, app, footer);
    match app.mode {
        Mode::Help => popup(f, "Keys", help_lines()),
        Mode::Detail => {
            if let Some(file) = app.selected_file() {
                popup(
                    f,
                    "File",
                    detail_lines(file, area.width.saturating_sub(8) as usize),
                );
            }
        }
        Mode::ConfirmCancel => popup(
            f,
            "Cancel scan?",
            vec![Line::from("y cancels the scan, any other key keeps it")],
        ),
        _ => {}
    }
}

fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}

fn draw_header<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let q = app.source.quota();
    let leader = app
        .source
        .nodes()
        .iter()
        .find(|n| n.leader)
        .map_or("none", |n| n.name.as_str());
    let line = Line::from(vec![
        Span::styled("glorfindel ", bold()),
        Span::styled(
            format!("[{}] ", app.source.name()),
            Style::new().fg(Color::Yellow),
        ),
        Span::raw(format!(
            "leader: {}  VT left today: {}/{}",
            clean(leader),
            q.day_left(),
            q.day_limit
        )),
    ]);
    f.render_widget(Paragraph::new(line), area);
}

fn draw_tabs<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let spans: Vec<Span> = Screen::ALL
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let style = if s == app.screen {
                bold().add_modifier(Modifier::REVERSED)
            } else {
                Style::new()
            };
            Span::styled(format!(" {} {} ", i + 1, s.title()), style)
        })
        .collect();
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_footer<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let hint = match (app.mode, app.screen) {
        (Mode::ScanPrompt, _) => "Enter start  Esc back",
        (Mode::SearchInput, _) => "type to search  Enter done  Esc done",
        (_, Screen::Files) => "Enter details  f filter  / search  ? help  q quit",
        (_, Screen::Actions) => "Space tick off  ? help  q quit",
        (_, Screen::Scan) => "s scan  x cancel  Tab next  ? help  q quit",
        _ => "Tab next  / search  ? help  q quit",
    };
    let lines = vec![
        Line::from(clean(&app.message)),
        Line::styled(hint, Style::new().add_modifier(Modifier::DIM)),
    ];
    f.render_widget(Paragraph::new(lines), area);
}

fn draw_scan<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let [top, bar, counts] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Length(3),
        Constraint::Min(0),
    ])
    .areas(area);
    let scan = app.source.scan();
    let width = area.width.saturating_sub(12) as usize;
    let state = match scan.phase {
        ScanPhase::Idle => "not started",
        ScanPhase::Running => "running",
        ScanPhase::Done => "finished",
        ScanPhase::Cancelled => "cancelled (results are incomplete)",
    };
    let lines = if app.mode == Mode::ScanPrompt {
        vec![
            Line::from("Folder to scan:"),
            Line::styled(format!("> {}_", fit(&app.input, width)), bold()),
        ]
    } else {
        vec![
            Line::from(format!("State:  {state}")),
            Line::from(format!("Folder: {}", fit(&scan.root, width))),
            Line::from(format!("Now:    {}", fit(&scan.current, width))),
        ]
    };
    f.render_widget(
        Paragraph::new(lines).block(Block::bordered().title("Scan")),
        top_fit(top, area),
    );
    let label = match scan.files_total {
        Some(t) => format!("{} / {} files", scan.files_done, t),
        None => format!("{} files", scan.files_done),
    };
    let gauge = Gauge::default()
        .block(Block::bordered())
        .ratio(scan.ratio().unwrap_or(0.0))
        .label(label)
        .gauge_style(Color::Blue);
    f.render_widget(gauge, bar);
    let lines: Vec<Line> = Verdict::ALL
        .iter()
        .map(|&v| {
            let n = app.source.files().iter().filter(|x| x.verdict == v).count();
            let style = if n > 0 {
                Style::new().fg(colour(v))
            } else {
                Style::new().add_modifier(Modifier::DIM)
            };
            Line::styled(format!("{:<14}{n:>7}", v.label()), style)
        })
        .collect();
    // Two columns, so all eight counts fit on a 16-row terminal.
    let [left, right] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(counts);
    let (a, b) = lines.split_at(4);
    f.render_widget(Paragraph::new(a.to_vec()), left);
    f.render_widget(Paragraph::new(b.to_vec()), right);
}

/// The status box needs three text rows plus borders; take them when there is room.
fn top_fit(top: Rect, body: Rect) -> Rect {
    Rect {
        height: top.height.min(body.height),
        ..top
    }
}

/// First row to draw so that `selected` stays visible.
///
/// ```
/// use glorfindel_tui::ui::window_start;
/// assert_eq!(window_start(0, 10), 0);
/// assert_eq!(window_start(25, 10), 16);
/// ```
pub fn window_start(selected: usize, height: usize) -> usize {
    selected.saturating_sub(height.saturating_sub(1))
}

fn file_line(file: &FileRecord, width: usize, selected: bool) -> Line<'static> {
    let mark = if is_deceptive(&file.path) { "!" } else { " " };
    let node: String = fit(&file.node, 8);
    let path = fit(&file.path, width.saturating_sub(27));
    let mut line = Line::from(vec![
        Span::styled(
            format!("{:<14}", file.verdict.label()),
            Style::new().fg(colour(file.verdict)),
        ),
        Span::raw(format!("{node:<9}{mark} {path}")),
    ]);
    if selected {
        line = line.style(Style::new().add_modifier(Modifier::REVERSED));
    }
    line
}

fn draw_list(
    f: &mut Frame,
    area: Rect,
    title: String,
    total: usize,
    selected: usize,
    empty: &str,
    row: impl Fn(usize, usize) -> Line<'static>,
) {
    let block = Block::bordered().title(title);
    let inner = block.inner(area);
    f.render_widget(block, area);
    if total == 0 {
        f.render_widget(
            Paragraph::new(empty.to_string()).wrap(Wrap { trim: true }),
            inner,
        );
        return;
    }
    let height = inner.height as usize;
    let start = window_start(selected, height);
    let lines: Vec<Line> = (start..total.min(start + height))
        .map(|i| row(i, inner.width as usize))
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_files<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let title = format!(
        "Files: {} ({})",
        app.filter.map_or("all", Verdict::label),
        app.rows().len()
    );
    let empty = if app.filter.is_some() {
        "No files with this verdict. Press f for the next filter."
    } else {
        "No files yet. Press s to start a scan."
    };
    draw_list(
        f,
        area,
        title,
        app.rows().len(),
        app.selected,
        empty,
        |i, w| file_line(&app.source.files()[app.rows()[i]], w, i == app.selected),
    );
}

fn draw_search<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let [input, list] = Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(area);
    let cursor = if app.mode == Mode::SearchInput {
        "_"
    } else {
        ""
    };
    let text = format!(
        "{}{cursor}",
        fit(&app.query, input.width.saturating_sub(4) as usize)
    );
    f.render_widget(
        Paragraph::new(text).block(Block::bordered().title("Path or SHA-256 (press /)")),
        input,
    );
    let title = format!("Results ({})", app.hits().len());
    let empty = if app.query.is_empty() {
        "Type part of a path or a hash."
    } else {
        "No scanned file matches. That says nothing about whether it is safe."
    };
    draw_list(
        f,
        list,
        title,
        app.hits().len(),
        app.selected,
        empty,
        |i, w| file_line(&app.hits()[i], w, i == app.selected),
    );
}

/// Uptime as days, hours and minutes.
///
/// ```
/// use glorfindel_tui::ui::uptime;
/// assert_eq!(uptime(90_060), "1d 1h 1m");
/// ```
pub fn uptime(secs: u64) -> String {
    format!(
        "{}d {}h {}m",
        secs / 86_400,
        secs % 86_400 / 3_600,
        secs % 3_600 / 60
    )
}

fn draw_nodes<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let nodes = app.source.nodes();
    let online = nodes.iter().filter(|n| n.online).count();
    let title = format!("Computers ({online} of {} online)", nodes.len());
    draw_list(
        f,
        area,
        title,
        nodes.len(),
        app.selected,
        "No computers reported. This one is running alone.",
        |i, _| {
            let n = &nodes[i];
            let role = if n.leader { "LEADER" } else { "member" };
            let (state, c) = if n.online {
                ("online", Color::Green)
            } else {
                ("OFFLINE", Color::Red)
            };
            let up = if n.online {
                uptime(n.uptime_secs)
            } else {
                "-".to_string()
            };
            let mut line = Line::from(vec![
                Span::raw(format!("{:<12}{role:<8}", fit(&n.name, 11))),
                Span::styled(format!("{state:<9}"), Style::new().fg(c)),
                Span::raw(format!("{up:<14}{:>9} files", n.files_hashed)),
            ]);
            if i == app.selected {
                line = line.style(Style::new().add_modifier(Modifier::REVERSED));
            }
            line
        },
    );
}

fn draw_actions<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let actions = app.actions();
    let left = actions.iter().filter(|a| !app.is_done(a.id)).count();
    let title = format!("After-actions ({left} left)");
    let empty = match app.source.scan().phase {
        ScanPhase::Done => "Nothing flagged. This does not prove the computer is safe.",
        _ => "Actions appear as the scan finds things.",
    };
    draw_list(
        f,
        area,
        title,
        actions.len(),
        app.selected,
        empty,
        |i, w| {
            let a = &actions[i];
            let tick = if app.is_done(a.id) { "[x]" } else { "[ ]" };
            let mut line = Line::from(format!("{tick} {}", fit(&a.text, w.saturating_sub(4))));
            if i == app.selected {
                line = line.style(Style::new().add_modifier(Modifier::REVERSED));
            }
            line
        },
    );
}

fn help_lines() -> Vec<Line<'static>> {
    [
        "1-5 or Tab   change screen",
        "s            start a scan",
        "x            cancel the scan",
        "/            search",
        "j k arrows   move; PgUp PgDn g G",
        "Enter        file details",
        "f            filter files by verdict",
        "Space        tick off an action",
        "q or Ctrl-C  quit",
        "Any key closes this.",
    ]
    .into_iter()
    .map(Line::from)
    .collect()
}

/// Splits `text` into pieces of at most `width` characters so nothing is hidden.
fn chunks(text: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(width.max(1))
        .map(|c| c.iter().collect())
        .collect()
}

fn detail_lines(file: &FileRecord, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::styled(
        file.verdict.label(),
        Style::new().fg(colour(file.verdict)),
    )];
    if is_deceptive(&file.path) {
        lines.push(Line::styled(
            "WARNING: name hides or reorders characters",
            Style::new().fg(Color::Red),
        ));
    }
    let found = file
        .detections
        .map_or("no engine counts".to_string(), |(a, b)| {
            format!("{a} of {b} engines")
        });
    let text = [
        format!("Path: {}", clean(&file.path)),
        format!("SHA-256: {}", clean(&file.sha256)),
        format!("Type: {}", clean(&file.mime)),
        format!("Detections: {found}"),
        format!("Source: {}", clean(&file.source)),
        format!("Computer: {}", clean(&file.node)),
    ];
    lines.extend(text.iter().flat_map(|t| chunks(t, width)).map(Line::from));
    lines
}

fn popup(f: &mut Frame, title: &str, lines: Vec<Line>) {
    let area = f.area();
    let width = area.width.saturating_sub(4).min(90);
    let height = (lines.len() as u16 + 2).min(area.height);
    let rect = Rect {
        x: (area.width - width) / 2,
        y: (area.height - height) / 2,
        width,
        height,
    };
    f.render_widget(Clear, rect);
    f.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(title.to_string())),
        rect,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::SampleSource;

    #[test]
    fn chunks_keeps_every_character() {
        assert_eq!(chunks("abcdefg", 3), ["abc", "def", "g"]);
        assert_eq!(chunks("ab", 0), ["a", "b"]);
        assert!(chunks("", 4).is_empty());
    }

    #[test]
    fn detail_lines_warn_only_for_deceptive_names() {
        let src = SampleSource::finished();
        let flat = |i: usize| {
            detail_lines(&src.files()[i], 200)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert!(flat(4).contains("WARNING"));
        assert!(!flat(0).contains("WARNING"));
        assert!(flat(0).contains("no engine counts"));
        assert!(flat(1).contains("58 of 72 engines"));
    }

    #[test]
    fn top_fit_never_exceeds_the_body() {
        let body = Rect::new(0, 0, 10, 2);
        assert_eq!(top_fit(Rect::new(0, 0, 10, 4), body).height, 2);
        assert_eq!(top_fit(Rect::new(0, 0, 10, 1), body).height, 1);
    }

    #[test]
    fn file_line_marks_deceptive_names_and_selection() {
        let src = SampleSource::finished();
        let line = file_line(&src.files()[4], 100, true);
        assert!(line.to_string().contains("! "));
        assert!(line.style.add_modifier.contains(Modifier::REVERSED));
        assert!(
            !file_line(&src.files()[0], 100, false)
                .to_string()
                .contains('!')
        );
    }
}
