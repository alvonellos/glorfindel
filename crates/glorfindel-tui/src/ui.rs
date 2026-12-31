//! Drawing. Reads [`App`], never changes its data.
//!
//! 2026-12-31 Claude (for alvonellos): lists draw only the rows that fit, so a frame
//! costs the same with ten files or a million.

use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::app::{App, Mode, Screen};
use crate::model::{FileRecord, ScanPhase, Triage, Verdict, date};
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
        Verdict::SeenBefore | Verdict::KnownSoftware => Color::Cyan,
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
    // No pop-ups: help, details and questions all take their place in the page.
    match (app.mode, app.screen) {
        (Mode::Help, _) => draw_help(f, body),
        (_, Screen::Scan) => draw_home(f, app, body),
        (Mode::Detail, _) => draw_detail(f, app, body),
        (_, Screen::Files) => draw_files(f, app, body),
        (_, Screen::Search) => draw_search(f, app, body),
        (_, Screen::Computers) => draw_nodes(f, app, body),
        (_, Screen::Actions) => draw_actions(f, app, body),
    }
    draw_footer(f, app, footer);
}

fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}

fn draw_header<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let quota = app.source.quota().map_or("unknown".to_string(), |q| {
        format!("{} of {}", q.day_left(), q.day_limit)
    });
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
            "server: {}  VT lookups left today: {quota}",
            clean(leader)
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
        (Mode::Detail, _) => "Esc back  Space mark  q back",
        (Mode::Help, _) => "any key closes this",
        (Mode::ConfirmCancel, _) => "y yes  any other key no",
        (_, Screen::Scan) => "s scan  p pause  x cancel  Space mark  Enter details  ? help  q quit",
        (_, Screen::Files) => "1-5 screens  Space mark  Enter details  f filter  ? help  q quit",
        (_, Screen::Actions) => "1-5 screens  s scan  Space mark done  ? help  q quit",
        _ => "1-5 screens  s scan  / search  ? help  q quit",
    };
    let message = if app.mode == Mode::ConfirmCancel {
        Line::styled(
            "Cancel the scan? y cancels it, any other key keeps it",
            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )
    } else {
        Line::from(clean(&app.message))
    };
    let lines = vec![
        message,
        Line::styled(hint, Style::new().add_modifier(Modifier::DIM)),
    ];
    f.render_widget(Paragraph::new(lines), area);
}

/// Draws a titled box and returns the space inside it.
fn panel(f: &mut Frame, area: Rect, title: String) -> Rect {
    let block = Block::bordered().title(Line::styled(
        title,
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    ));
    let inner = block.inner(area);
    f.render_widget(block, area);
    inner
}

/// A byte count in the largest unit that keeps it readable.
///
/// ```
/// use glorfindel_tui::ui::bytes;
/// assert_eq!(bytes(512), "512 B");
/// assert_eq!(bytes(1_572_864), "1.5 MB");
/// ```
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// `label  [#####-----]  detail`, drawn in text so it reads without colour.
fn meter(label: &str, ratio: f64, detail: &str, width: usize) -> Line<'static> {
    let ratio = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cells = width
        .saturating_sub(12 + detail.chars().count())
        .clamp(5, 20);
    let full = (ratio * cells as f64).round() as usize;
    let colour = match ratio {
        r if r >= 0.9 => Color::Red,
        r if r >= 0.7 => Color::Yellow,
        _ => Color::Green,
    };
    Line::from(vec![
        Span::raw(format!("{label:<7}")),
        Span::styled("#".repeat(full), Style::new().fg(colour)),
        Span::styled("-".repeat(cells - full), Style::new().fg(Color::DarkGray)),
        Span::raw(format!(" {detail}")),
    ])
}

fn draw_system<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let inner = panel(f, area, "This computer".to_string());
    let width = inner.width as usize;
    let lines = match app.stats {
        None => vec![Line::from("Reading this computer...")],
        Some(s) => {
            let share = |a: u64, b: u64| a as f64 / b.max(1) as f64;
            vec![
                meter(
                    "CPU",
                    f64::from(s.cpu_percent) / 100.0,
                    &format!("{:.0}%", s.cpu_percent),
                    width,
                ),
                meter(
                    "Memory",
                    share(s.mem_used, s.mem_total),
                    &format!("{} of {}", bytes(s.mem_used), bytes(s.mem_total)),
                    width,
                ),
                meter(
                    "Disk",
                    share(s.disk_used, s.disk_total),
                    &format!("{} of {}", bytes(s.disk_used), bytes(s.disk_total)),
                    width,
                ),
                Line::from(format!("Up     {}", uptime(s.uptime_secs))),
            ]
        }
    };
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_network<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let inner = panel(f, area, "Network".to_string());
    let nodes = app.source.nodes();
    let online = nodes.iter().filter(|n| n.online).count();
    let leader = nodes
        .iter()
        .find(|n| n.leader)
        .map_or("none".to_string(), |n| clean(&n.name));
    let traffic = app.stats.map_or("Down -  Up -".to_string(), |s| {
        format!(
            "Down {}/s  Up {}/s",
            bytes(s.received_per_sec),
            bytes(s.sent_per_sec)
        )
    });
    let mut lines = vec![
        Line::from(format!(
            "Computers {online} of {} online  server {leader}",
            nodes.len()
        )),
        Line::from(traffic),
        // The network layer does not report these yet; say so rather than guess.
        Line::styled(
            "Multicast -  Broadcast -  SNMP -",
            Style::new().add_modifier(Modifier::DIM),
        ),
    ];
    lines.extend(nodes.iter().map(|n| {
        let you = if n.you { " (you)" } else { "" };
        let (state, c) = if n.online {
            ("online", Color::Green)
        } else {
            ("OFFLINE", Color::Red)
        };
        Line::from(vec![
            Span::raw(format!("  {:<14}", fit(&n.name, 13))),
            Span::styled(state, Style::new().fg(c)),
            Span::raw(you),
        ])
    }));
    f.render_widget(Paragraph::new(lines), inner);
}

/// The dashboard: this computer and the network on top, results underneath.
fn draw_home<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let top = (area.height / 2)
        .clamp(5, 12)
        .min(area.height.saturating_sub(7));
    let [upper, lower] =
        Layout::vertical([Constraint::Length(top), Constraint::Min(0)]).areas(area);
    // Under 80 columns side by side would cut both, so they stack.
    let halves = [Constraint::Percentage(50), Constraint::Percentage(50)];
    let [left, right] = if area.width >= 80 {
        Layout::horizontal(halves).areas(upper)
    } else {
        Layout::vertical(halves).areas(upper)
    };
    draw_system(f, app, left);
    draw_network(f, app, right);
    draw_scanned(f, app, lower);
}

fn draw_scanned<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let title = match app.filter {
        Some(v) => format!("Scanned: only {} (Esc shows all)", v.label()),
        None => "Scanned".to_string(),
    };
    let inner = panel(f, area, title);
    let width = inner.width as usize;
    if app.mode == Mode::ScanPrompt {
        let lines = vec![
            Line::from("Folder to scan:"),
            Line::styled(
                format!("> {}_", fit(&app.input, width.saturating_sub(4))),
                bold(),
            ),
        ];
        f.render_widget(Paragraph::new(lines), inner);
        return;
    }
    if app.mode == Mode::Detail {
        if let Some(file) = app.selected_file() {
            f.render_widget(Paragraph::new(detail_lines(file, width)), inner);
        }
        return;
    }
    let scan = app.source.scan();
    if scan.phase == ScanPhase::Idle && app.source.connected() && app.source.files().is_empty() {
        let welcome = vec![
            Line::styled("Check your files for known malware.", bold()),
            Line::from("Only file fingerprints (hashes) are looked up."),
            Line::from("Your files are never uploaded."),
            Line::styled("Press s to start.", bold()),
        ];
        f.render_widget(Paragraph::new(welcome).wrap(Wrap { trim: true }), inner);
        return;
    }
    let [status, summary, table] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(inner);
    let state = match scan.phase {
        ScanPhase::Idle => "Not started",
        ScanPhase::Running => "Scanning",
        ScanPhase::Paused => "PAUSED",
        ScanPhase::Done => "Finished",
        ScanPhase::Cancelled => "Cancelled (results are incomplete)",
        ScanPhase::Failed => "Failed (results are incomplete)",
    };
    let count = match scan.files_total {
        Some(total) => format!("{} of {total} files", scan.files_done),
        None => format!("{} files (still counting)", scan.files_done),
    };
    let here = if scan.phase == ScanPhase::Running {
        &scan.current
    } else {
        &scan.root
    };
    let lead = format!("{state}: {count}  ");
    let here = fit(here, width.saturating_sub(lead.chars().count()));
    f.render_widget(Paragraph::new(format!("{lead}{here}")), status);
    f.render_widget(Paragraph::new(summary_line(app)), summary);
    // The strip about the highlighted file only appears when rows can spare it.
    let strip = if table.height >= 7 && app.selected_file().is_some() {
        2
    } else {
        0
    };
    let [table, detail] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(strip)]).areas(table);
    draw_table(f, app, table);
    if strip > 0
        && let Some(file) = app.selected_file()
    {
        f.render_widget(Paragraph::new(strip_lines(file, width)), detail);
    }
}

/// Where the highlighted file is and what to do about it.
fn strip_lines(file: &FileRecord, width: usize) -> Vec<Line<'static>> {
    let h = &file.history;
    let dates = format!(
        "  created {}  accessed {}",
        date(h.created),
        date(h.accessed)
    );
    let path = fit(&file.path, width.saturating_sub(dates.chars().count()));
    vec![
        Line::styled(
            format!("{path}{dates}"),
            Style::new().add_modifier(Modifier::DIM),
        ),
        Line::from(format!("What to do: {}", advice(file.verdict))),
    ]
}

fn advice(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Malicious => "Do not open it. Disconnect that computer and remove it.",
        Verdict::Suspicious => "Do not run it until you know where it came from.",
        Verdict::KnownGood => "Nothing.",
        _ => "If you do not recognise it, do not run it.",
    }
}

/// Counts of the three kinds, then what to do about them.
fn summary_line<S: DataSource>(app: &App<S>) -> Line<'static> {
    // With no list to count, a row of zeros would read as good news.
    if app.source.files_note().is_some() {
        return Line::styled(headline(app), bold());
    }
    let mut spans = Vec::new();
    for triage in [Triage::Dirty, Triage::Questionable, Triage::NoDetections] {
        let n = app
            .source
            .files()
            .iter()
            .filter(|f| f.verdict.triage() == triage)
            .count();
        let n = if app.source.only_flagged() && triage == Triage::NoDetections {
            "-".to_string()
        } else {
            n.to_string()
        };
        spans.push(Span::styled(
            format!("{} {n}  ", triage.label()),
            Style::new().fg(triage_colour(triage)),
        ));
    }
    spans.push(Span::styled(headline(app), bold()));
    Line::from(spans)
}

fn triage_colour(t: Triage) -> Color {
    match t {
        Triage::Dirty => Color::Red,
        Triage::Questionable => Color::Yellow,
        Triage::NoDetections => Color::Green,
    }
}

/// The one line that answers "am I in trouble, and what do I press next?"
fn headline<S: DataSource>(app: &App<S>) -> String {
    let scan = app.source.scan();
    let bad = app
        .source
        .files()
        .iter()
        .filter(|f| f.verdict == Verdict::Malicious)
        .count();
    let done = scan.phase == ScanPhase::Done;
    let text = if bad > 0 {
        return format!("{bad} malicious file(s): press 5.");
    } else if app.source.files_note().is_some() {
        if scan.flagged > 0 {
            return format!("{} file(s) flagged; details unavailable.", scan.flagged);
        }
        // Nothing listed is not the same as nothing found.
        if done {
            "Findings cannot be listed yet. Do not read this as safe."
        } else {
            ""
        }
    } else if app
        .source
        .files()
        .iter()
        .any(|f| f.verdict == Verdict::Suspicious)
    {
        "Suspicious files found."
    } else if done {
        "Nothing flagged, which is not proof of safety."
    } else {
        ""
    };
    text.to_string()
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

/// Width of the status column.
const STATUS: usize = 14;

/// Optional columns: heading, width, and the space needed before it is shown.
/// The order is the order on screen; the threshold decides what goes first.
const COLUMNS: [(&str, usize, usize); 9] = [
    ("Why", 15, 70),
    ("Hits", 5, 70),
    ("Seen", 5, 90),
    ("Nodes", 6, 90),
    ("Last seen", 11, 105),
    ("Modified", 11, 120),
    ("Virus name", 18, 140),
    ("Created", 11, 160),
    ("Accessed", 11, 160),
];

/// The file's name without its folders, for either kind of slash.
fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or(path)
}

/// `text` cut or padded to exactly `width` terminal cells.
fn pad(text: &str, width: usize) -> String {
    let text = fit(text, width.saturating_sub(1));
    let used = unicode_width::UnicodeWidthStr::width(text.as_str());
    format!("{text}{}", " ".repeat(width.saturating_sub(used)))
}

fn cell(column: &str, file: &FileRecord) -> String {
    let h = &file.history;
    let count = |n: Option<u32>| n.map_or("-".to_string(), |n| n.to_string());
    match column {
        "Why" => file.verdict.label().to_string(),
        "Hits" => file
            .detections
            .map_or("-".to_string(), |(a, _)| a.to_string()),
        "Seen" => count(h.seen),
        "Nodes" => count(h.nodes_seen),
        "Last seen" => date(h.last_seen),
        "Modified" => date(h.modified),
        "Created" => date(h.created),
        "Accessed" => date(h.accessed),
        _ if h.names.is_empty() => "-".to_string(),
        _ => h.names.join(", "),
    }
}

/// Columns that fit, and the room left for the file name.
fn columns(width: usize) -> (Vec<(&'static str, usize)>, usize) {
    let shown: Vec<_> = COLUMNS
        .iter()
        .filter(|c| width >= c.2)
        .map(|c| (c.0, c.1))
        .collect();
    // 4 for the tick box, 2 for the disguised-name mark.
    let used = 6 + STATUS + shown.iter().map(|c| c.1).sum::<usize>();
    (shown, width.saturating_sub(used).max(8))
}

fn heading_line(width: usize) -> Line<'static> {
    let (shown, name) = columns(width);
    let mut text = format!("      {}{}", pad("Status", STATUS), pad("Name", name));
    for (title, w) in shown {
        text.push_str(&pad(title, w));
    }
    Line::styled(text, bold())
}

fn file_line(file: &FileRecord, width: usize, selected: bool, marked: bool) -> Line<'static> {
    let (shown, name) = columns(width);
    let tick = if marked { "[x] " } else { "[ ] " };
    let disguised = if is_deceptive(&file.path) { "! " } else { "  " };
    let triage = file.verdict.triage();
    let mut rest = pad(basename(&file.path), name);
    for (column, w) in shown {
        rest.push_str(&pad(&cell(column, file), w));
    }
    let mut line = Line::from(vec![
        Span::raw(format!("{tick}{disguised}")),
        Span::styled(
            pad(triage.label(), STATUS),
            Style::new().fg(triage_colour(triage)),
        ),
        Span::raw(rest),
    ]);
    if selected {
        line = line.style(Style::new().add_modifier(Modifier::REVERSED));
    }
    line
}

/// Heading and the visible rows of the filtered file list.
fn draw_table<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let [heading, rows] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
    f.render_widget(
        Paragraph::new(heading_line(heading.width as usize)),
        heading,
    );
    let note = app
        .source
        .files_note()
        .map(|n| format!("File list unavailable: {}", clean(n)));
    let empty = if app.filter.is_some() {
        "No files with this verdict. Press f for the next filter."
    } else {
        "No files yet. Press s to start a scan."
    };
    let total = app.rows().len();
    if total == 0 {
        let text = note.unwrap_or_else(|| empty.to_string());
        f.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), rows);
        return;
    }
    let height = rows.height as usize;
    let start = window_start(app.selected, height);
    let lines: Vec<Line> = (start..total.min(start + height))
        .map(|i| {
            let file = &app.source.files()[app.rows()[i]];
            let marked = app.ticks.marked(file);
            file_line(file, rows.width as usize, i == app.selected, marked)
        })
        .collect();
    f.render_widget(Paragraph::new(lines), rows);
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
    let all = if app.source.only_flagged() {
        "flagged only"
    } else {
        "all"
    };
    let title = format!(
        "Files: {} ({})  ! = disguised name",
        app.filter.map_or(all, Verdict::label),
        app.rows().len()
    );
    let inner = panel(f, area, title);
    draw_table(f, app, inner);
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
        |i, w| {
            let file = &app.hits()[i];
            file_line(file, w, i == app.selected, app.ticks.marked(file))
        },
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
            let role = if n.leader { "SERVER" } else { "" };
            let you = if n.you { " (you)" } else { "" };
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
                Span::raw(format!(
                    "{up:<14}{:>9} files{you}",
                    n.files_hashed
                        .filter(|_| n.online)
                        .map_or("-".to_string(), |n| n.to_string())
                )),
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
    let title = format!("To do: {left} left (Space marks done)");
    let empty = match app.source.scan().phase {
        ScanPhase::Done => "Nothing flagged. This does not prove the computer is safe.",
        _ => "Actions appear as the scan finds things.",
    };
    let note = app.source.files_note().map(|n| {
        format!(
            "Cannot list findings: {}. This is not a clean result.",
            clean(n)
        )
    });
    let empty = note.as_deref().unwrap_or(empty);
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
        "p            pause or carry on",
        "x            cancel the scan",
        "/            search",
        "j k arrows   move; PgUp PgDn g G",
        "Enter        file details",
        "Space        mark a file for quarantine, or an action done",
        "f F Esc      next filter, previous filter, show all",
        "q or Ctrl-C  quit",
    ]
    .into_iter()
    .map(Line::from)
    .collect()
}

fn draw_help(f: &mut Frame, area: Rect) {
    let inner = panel(f, area, "Keys".to_string());
    let mut lines = help_lines();
    // Meanings are added only where they all fit.
    if inner.height as usize > lines.len() + Verdict::ALL.len() {
        lines.push(Line::from(""));
        lines.extend(
            Verdict::ALL
                .iter()
                .map(|v| Line::from(format!("{:<15}{}", v.label(), v.meaning()))),
        );
    }
    f.render_widget(Paragraph::new(lines), inner);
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
    let triage = file.verdict.triage();
    let mut lines = vec![Line::from(vec![
        Span::styled(
            format!("{}  ", triage.label()),
            Style::new()
                .fg(triage_colour(triage))
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(file.verdict.label(), Style::new().fg(colour(file.verdict))),
    ])];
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
    let h = &file.history;
    let count = |n: Option<u32>| n.map_or("-".to_string(), |n| n.to_string());
    let names = if h.names.is_empty() {
        "-".to_string()
    } else {
        clean(&h.names.join(", "))
    };
    let sha = if file.sha256.is_empty() {
        "unavailable".to_string()
    } else {
        clean(&file.sha256)
    };
    // Advice comes early so a short window still shows it.
    let text = [
        format!("What to do: {}", advice(file.verdict)),
        format!("Path: {}", clean(&file.path)),
        format!("SHA-256: {sha}"),
        format!("Detections: {found}"),
        format!("Virus names: {names}"),
        format!(
            "Seen {}  Computers {}  Last seen {}",
            count(h.seen),
            count(h.nodes_seen),
            date(h.last_seen)
        ),
        format!(
            "Created {}  Accessed {}  Modified {} (UTC)",
            date(h.created),
            date(h.accessed),
            date(h.modified)
        ),
        format!("Type: {}", clean(&file.mime)),
        format!("Source: {}", clean(&file.source)),
        format!("Computer: {}", clean(&file.node)),
    ];
    lines.extend(text.iter().flat_map(|t| chunks(t, width)).map(Line::from));
    lines
}

fn draw_detail<S: DataSource>(f: &mut Frame, app: &App<S>, area: Rect) {
    let inner = panel(f, area, "File (Esc goes back)".to_string());
    if let Some(file) = app.selected_file() {
        let lines = detail_lines(file, inner.width as usize);
        f.render_widget(Paragraph::new(lines), inner);
    }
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
    fn file_line_marks_deceptive_names_and_selection() {
        let src = SampleSource::finished();
        let line = file_line(&src.files()[4], 100, true, true);
        assert!(line.to_string().contains("! "));
        assert!(line.style.add_modifier.contains(Modifier::REVERSED));
        assert!(
            !file_line(&src.files()[0], 100, false, false)
                .to_string()
                .contains('!')
        );
    }
}
