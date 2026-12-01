//! TUI state: what the keys do, and what is shown. No terminal access, so it is tested
//! by feeding key events.

use crate::meter::Snapshot;
use crate::view::ViewOptions;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

struct Tab {
    title: String,
    rows: usize,
    selected: usize,
}

pub struct App {
    tabs: Vec<Tab>,
    tab: usize,
    bytes: bool,
    quit: bool,
    /// While paused: the frame being shown.
    frozen: Option<Option<Vec<Snapshot>>>,
}

impl App {
    /// A single path.
    pub fn new(title: &str, rows: usize) -> App {
        App::with_tabs(vec![(title.to_string(), rows)])
    }

    /// One tab per path: its title and number of taps.
    pub fn with_tabs(tabs: Vec<(String, usize)>) -> App {
        App {
            tabs: tabs
                .into_iter()
                .map(|(title, rows)| Tab {
                    title,
                    rows,
                    selected: 0,
                })
                .collect(),
            tab: 0,
            bytes: false,
            quit: false,
            frozen: None,
        }
    }

    /// The path being shown.
    pub fn tab(&self) -> usize {
        self.tab
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let tabs = self.tabs.len();
        let current = &mut self.tabs[self.tab];
        match key.code {
            KeyCode::Char('c') if ctrl => self.quit = true,
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Up | KeyCode::Char('k') => {
                current.selected = current.selected.saturating_sub(1)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                current.selected = (current.selected + 1).min(current.rows.saturating_sub(1));
            }
            KeyCode::Char('p') => {
                // Pausing keeps the next frame offered to `shown`.
                self.frozen = match self.frozen {
                    None => Some(None),
                    Some(_) => None,
                };
            }
            KeyCode::Char('s') => self.bytes = !self.bytes,
            KeyCode::Tab => self.switch_to((self.tab + 1) % tabs),
            KeyCode::BackTab => self.switch_to((self.tab + tabs - 1) % tabs),
            KeyCode::Char(c @ '1'..='9') => {
                let i = c as usize - '1' as usize;
                if i < tabs {
                    self.switch_to(i);
                }
            }
            _ => {}
        }
    }

    fn switch_to(&mut self, tab: usize) {
        if tab != self.tab {
            self.tab = tab;
            // Still paused, but on the new path's next frame.
            if self.frozen.is_some() {
                self.frozen = Some(None);
            }
        }
    }

    pub fn should_quit(&self) -> bool {
        self.quit
    }

    /// The frame to display, given the live one for the current path: the live frame,
    /// unless paused.
    pub fn shown(&mut self, live: Vec<Snapshot>) -> Vec<Snapshot> {
        match &mut self.frozen {
            None => live,
            Some(frame) => frame.get_or_insert(live).clone(),
        }
    }

    pub fn view_options(&self) -> ViewOptions {
        let tab = &self.tabs[self.tab];
        ViewOptions {
            title: tab.title.clone(),
            selected: tab.selected,
            bytes: self.bytes,
            grid: false,
            paused: self.frozen.is_some(),
            tabs: self.tabs.iter().map(|t| t.title.clone()).collect(),
            tab: self.tab,
        }
    }
}
