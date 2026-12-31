//! Screen state and key handling. No drawing and no terminal here.
//!
//! 2026-12-31 Claude (for alvonellos): one function per input mode keeps every key's
//! meaning in one place and lets tests drive the whole interface with events.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::model::{AfterAction, FileRecord, ScanPhase, Verdict, after_actions};
use crate::source::DataSource;
use crate::stats::{Monitor, SystemStats};
use crate::ticks::{MemoryTicks, Ticks};

/// Most rows a search asks for.
pub const SEARCH_LIMIT: usize = 500;
/// Rows moved by Page Up and Page Down.
const PAGE: isize = 10;

/// The five screens, in tab order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// The dashboard: this computer, the others, and what was scanned.
    Scan,
    /// Every file with its verdict.
    Files,
    /// Find by path or hash.
    Search,
    /// The computers and which one leads.
    Computers,
    /// What to do next.
    Actions,
}

impl Screen {
    /// Tab order.
    pub const ALL: [Screen; 5] = [
        Screen::Scan,
        Screen::Files,
        Screen::Search,
        Screen::Computers,
        Screen::Actions,
    ];

    /// Tab title.
    pub fn title(self) -> &'static str {
        match self {
            Screen::Scan => "Home",
            Screen::Files => "Files",
            Screen::Search => "Search",
            Screen::Computers => "Computers",
            Screen::Actions => "Actions",
        }
    }
}

/// What typing currently does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Keys are commands.
    Normal,
    /// Typing a folder to scan.
    ScanPrompt,
    /// Typing a search.
    SearchInput,
    /// Asking before a scan is cancelled.
    ConfirmCancel,
    /// Key help is open.
    Help,
    /// One file's details are open.
    Detail,
}

/// All interface state.
pub struct App<S: DataSource> {
    /// Data behind the screens.
    pub source: S,
    /// Visible screen.
    pub screen: Screen,
    /// Input mode.
    pub mode: Mode,
    /// Text being typed for a scan folder.
    pub input: String,
    /// Current search text.
    pub query: String,
    /// Show only this verdict on the Files screen.
    pub filter: Option<Verdict>,
    /// Selected row on the visible list.
    pub selected: usize,
    /// Last message for the person.
    pub message: String,
    /// Set once the person asks to leave.
    pub quit: bool,
    /// Latest reading of this computer, if any.
    pub stats: Option<SystemStats>,
    /// Where ticks are saved.
    pub ticks: Box<dyn Ticks>,
    /// Takes readings; none in tests unless given.
    pub monitor: Option<Box<dyn Monitor>>,
    // Cached so a large list is filtered once per change, not once per frame.
    rows: Vec<usize>,
    rows_key: Option<(u64, Option<Verdict>)>,
    hits: Vec<FileRecord>,
    hits_key: Option<(u64, String)>,
}

impl<S: DataSource> App<S> {
    /// Starts on the Scan screen.
    ///
    /// ```
    /// use glorfindel_tui::{app::{App, Screen}, source::SampleSource};
    /// assert_eq!(App::new(SampleSource::new()).screen, Screen::Scan);
    /// ```
    pub fn new(source: S) -> Self {
        let mut app = App {
            source,
            screen: Screen::Scan,
            mode: Mode::Normal,
            input: String::new(),
            query: String::new(),
            filter: None,
            selected: 0,
            message: "Press s to start a scan, ? for help".to_string(),
            quit: false,
            stats: None,
            ticks: Box::new(MemoryTicks::default()),
            monitor: None,
            rows: Vec::new(),
            rows_key: None,
            hits: Vec::new(),
            hits_key: None,
        };
        app.refresh();
        app
    }

    /// Lets the source advance, then updates cached lists.
    pub fn tick(&mut self) {
        let before = self.source.scan().phase;
        self.source.tick();
        if let Some(reading) = self.monitor.as_mut().and_then(|m| m.sample()) {
            self.stats = Some(reading);
        }
        if let Some(e) = self.source.take_error() {
            self.message = e;
        }
        // The footer must not keep saying "started" once the scan is over.
        if before == ScanPhase::Running && self.source.scan().phase == ScanPhase::Done {
            self.message = "Scan finished. Press 5 for what to do next".to_string();
        }
        self.refresh();
    }

    /// Rebuilds cached lists when their inputs changed and keeps the selection valid.
    fn refresh(&mut self) {
        let rev = self.source.revision();
        if self.rows_key != Some((rev, self.filter)) {
            let files = self.source.files();
            let filter = self.filter;
            self.rows = (0..files.len())
                .filter(|&i| filter.is_none_or(|v| files[i].verdict == v))
                .collect();
            // Worst first; the sort is stable so equal verdicts keep scan order.
            self.rows
                .sort_by_key(|&i| Verdict::ALL.iter().position(|&v| v == files[i].verdict));
            self.rows_key = Some((rev, filter));
        }
        if self.hits_key.as_ref() != Some(&(rev, self.query.clone())) {
            self.hits = self.source.search(&self.query, SEARCH_LIMIT);
            self.hits_key = Some((rev, self.query.clone()));
        }
        self.selected = self.selected.min(self.len().saturating_sub(1));
    }

    /// Indices into the source's files, filtered and worst first.
    pub fn rows(&self) -> &[usize] {
        &self.rows
    }

    /// Current search results.
    pub fn hits(&self) -> &[FileRecord] {
        &self.hits
    }

    /// The after-action list.
    pub fn actions(&self) -> Vec<AfterAction> {
        let scan = self.source.scan();
        let mut actions = after_actions(self.source.files(), scan.phase);
        // Without the list, a flagged count must still not read as "nothing".
        if self.source.files_note().is_some() && scan.flagged > 0 {
            let text = format!(
                "{} file(s) were flagged; search for them before using this computer",
                scan.flagged
            );
            actions.insert(
                0,
                AfterAction {
                    id: "flagged",
                    text,
                },
            );
        }
        actions
    }

    /// Whether an action was ticked off.
    pub fn is_done(&self, id: &str) -> bool {
        self.ticks.done(id)
    }

    /// Length of the list on the visible screen.
    pub fn len(&self) -> usize {
        match self.screen {
            Screen::Scan | Screen::Files => self.rows.len(),
            Screen::Search => self.hits.len(),
            Screen::Computers => self.source.nodes().len(),
            Screen::Actions => self.actions().len(),
        }
    }

    /// True when the visible screen has no rows.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The highlighted file on Files or Search.
    pub fn selected_file(&self) -> Option<&FileRecord> {
        match self.screen {
            Screen::Scan | Screen::Files => self
                .rows
                .get(self.selected)
                .and_then(|&i| self.source.files().get(i)),
            Screen::Search => self.hits.get(self.selected),
            _ => None,
        }
    }

    /// Handles one key.
    pub fn on_key(&mut self, key: KeyEvent) {
        // Windows reports press and release; acting on both doubles every key.
        if key.kind == KeyEventKind::Release {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            if key.code == KeyCode::Char('c') {
                self.quit = true;
            }
            return;
        }
        match self.mode {
            Mode::Normal => self.normal(key.code),
            Mode::ScanPrompt => self.scan_prompt(key.code),
            Mode::SearchInput => self.search_input(key.code),
            Mode::ConfirmCancel => self.confirm_cancel(key.code),
            Mode::Help => self.mode = Mode::Normal,
            Mode::Detail => {
                if key.code == KeyCode::Char(' ') {
                    self.toggle_mark();
                }
                if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    self.mode = Mode::Normal;
                }
            }
        }
        self.refresh();
    }

    fn show(&mut self, screen: Screen) {
        if self.screen != screen {
            self.screen = screen;
            self.selected = 0;
        }
    }

    fn cycle(&mut self, step: usize) {
        let here = Screen::ALL
            .iter()
            .position(|&s| s == self.screen)
            .unwrap_or(0);
        self.show(Screen::ALL[(here + step) % Screen::ALL.len()]);
    }

    fn move_by(&mut self, delta: isize) {
        let last = self.len().saturating_sub(1);
        self.selected = self.selected.saturating_add_signed(delta).min(last);
    }

    fn normal(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char(c @ '1'..='5') => self.show(Screen::ALL[c as usize - '1' as usize]),
            KeyCode::Tab | KeyCode::Right => self.cycle(1),
            KeyCode::BackTab | KeyCode::Left => self.cycle(Screen::ALL.len() - 1),
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::PageUp => self.move_by(-PAGE),
            KeyCode::PageDown => self.move_by(PAGE),
            KeyCode::Home | KeyCode::Char('g') => self.selected = 0,
            KeyCode::End | KeyCode::Char('G') => self.selected = self.len().saturating_sub(1),
            KeyCode::Char('/') => {
                self.show(Screen::Search);
                self.mode = Mode::SearchInput;
            }
            KeyCode::Char('s') => {
                self.show(Screen::Scan);
                let root = &self.source.scan().root;
                // Never an empty prompt: a first-time person can just press Enter.
                self.input = if !root.is_empty() {
                    root.clone()
                } else if cfg!(windows) {
                    "C:\\".to_string()
                } else {
                    "/".to_string()
                };
                self.mode = Mode::ScanPrompt;
            }
            KeyCode::Char('x') => {
                if matches!(
                    self.source.scan().phase,
                    ScanPhase::Running | ScanPhase::Paused
                ) {
                    self.mode = Mode::ConfirmCancel;
                } else {
                    self.message = "No scan is running".to_string();
                }
            }
            KeyCode::Char('f') if matches!(self.screen, Screen::Scan | Screen::Files) => {
                self.next_filter()
            }
            KeyCode::Char('F') if matches!(self.screen, Screen::Scan | Screen::Files) => {
                self.previous_filter()
            }
            KeyCode::Esc if self.filter.is_some() => {
                self.filter = None;
                self.selected = 0;
            }
            KeyCode::Char('p') => {
                self.message = match self.source.toggle_pause() {
                    Ok(true) => "Scan paused. Press p to carry on".to_string(),
                    Ok(false) => "Scan resumed".to_string(),
                    Err(e) => e,
                };
            }
            KeyCode::Char(' ') if self.selected_file().is_some() => self.toggle_mark(),
            KeyCode::Char(' ') if self.screen == Screen::Actions => {
                if let Some(action) = self.actions().get(self.selected)
                    && let Err(e) = self.ticks.toggle_done(action.id)
                {
                    self.message = e;
                }
            }
            KeyCode::Enter if self.selected_file().is_some() => self.mode = Mode::Detail,
            _ => {}
        }
    }

    /// Ticks or unticks the highlighted file for quarantine.
    fn toggle_mark(&mut self) {
        if let Some(file) = self.selected_file().cloned() {
            self.message = match self.ticks.toggle_file(&file) {
                Ok(true) => "Marked for quarantine. Nothing has been moved".to_string(),
                Ok(false) => "Mark removed".to_string(),
                Err(e) => e,
            };
        }
    }

    fn next_filter(&mut self) {
        self.filter = match self.filter {
            None => Some(Verdict::ALL[0]),
            Some(v) => Verdict::ALL.iter().skip_while(|&&x| x != v).nth(1).copied(),
        };
        self.selected = 0;
    }

    fn previous_filter(&mut self) {
        self.filter = match self.filter {
            None => Verdict::ALL.last().copied(),
            Some(v) => Verdict::ALL
                .iter()
                .rev()
                .skip_while(|&&x| x != v)
                .nth(1)
                .copied(),
        };
        self.selected = 0;
    }

    fn scan_prompt(&mut self, code: KeyCode) {
        match code {
            KeyCode::Esc => self.mode = Mode::Normal,
            KeyCode::Backspace => {
                self.input.pop();
            }
            KeyCode::Char(c) => self.input.push(c),
            KeyCode::Enter => match self.source.start_scan(&self.input) {
                Ok(()) => {
                    // Ticks belong to the scan they were made on.
                    self.message = match self.ticks.clear_done() {
                        Ok(()) => "Scan started".to_string(),
                        Err(e) => e,
                    };
                    self.mode = Mode::Normal;
                }
                Err(e) => self.message = e,
            },
            _ => {}
        }
    }

    fn search_input(&mut self, code: KeyCode) {
        match code {
            KeyCode::Esc | KeyCode::Enter => self.mode = Mode::Normal,
            KeyCode::Backspace => {
                self.query.pop();
                self.selected = 0;
            }
            KeyCode::Char(c) => {
                self.query.push(c);
                self.selected = 0;
            }
            KeyCode::Up => self.move_by(-1),
            KeyCode::Down => self.move_by(1),
            _ => {}
        }
    }

    fn confirm_cancel(&mut self, code: KeyCode) {
        if code == KeyCode::Char('y') {
            self.message = match self.source.cancel_scan() {
                Ok(()) => "Scan cancelled".to_string(),
                Err(e) => e,
            };
        }
        self.mode = Mode::Normal;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::SampleSource;

    #[test]
    fn rows_are_rebuilt_only_when_inputs_change() {
        let mut app = App::new(SampleSource::finished());
        let key = app.rows_key;
        app.tick();
        assert_eq!(
            app.rows_key, key,
            "a finished scan does not change the list"
        );
        app.filter = Some(Verdict::Malicious);
        app.refresh();
        assert_ne!(app.rows_key, key);
        assert_eq!(app.rows.len(), 2);
    }

    #[test]
    fn refresh_pulls_selection_back_into_range() {
        let mut app = App::new(SampleSource::finished());
        app.screen = Screen::Files;
        app.selected = 999;
        app.refresh();
        assert_eq!(app.selected, app.rows.len() - 1);
    }

    #[test]
    fn filter_cycles_through_every_verdict_then_all() {
        let mut app = App::new(SampleSource::finished());
        let mut seen = Vec::new();
        for _ in 0..Verdict::ALL.len() {
            app.next_filter();
            seen.push(app.filter.expect("a verdict"));
        }
        assert_eq!(seen, Verdict::ALL);
        app.next_filter();
        assert_eq!(app.filter, None);
    }
}
