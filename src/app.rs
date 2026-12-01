//! TUI state: what the keys do, and what is shown. No terminal access, so it is tested
//! by feeding key events.

use crate::meter::Snapshot;
use crate::view::ViewOptions;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

pub struct App {
    title: String,
    rows: usize,
    selected: usize,
    bytes: bool,
    quit: bool,
    /// While paused: the frame being shown.
    frozen: Option<Option<Vec<Snapshot>>>,
}

impl App {
    pub fn new(title: &str, rows: usize) -> App {
        App {
            title: title.to_string(),
            rows,
            selected: 0,
            bytes: false,
            quit: false,
            frozen: None,
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('c') if ctrl => self.quit = true,
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
                self.selected = (self.selected + 1).min(self.rows.saturating_sub(1));
            }
            KeyCode::Char('p') => {
                // Pausing keeps the next frame offered to `shown`.
                self.frozen = match self.frozen {
                    None => Some(None),
                    Some(_) => None,
                };
            }
            KeyCode::Char('s') => self.bytes = !self.bytes,
            _ => {}
        }
    }

    pub fn should_quit(&self) -> bool {
        self.quit
    }

    /// The frame to display, given the live one: the live frame, unless paused.
    pub fn shown(&mut self, live: Vec<Snapshot>) -> Vec<Snapshot> {
        match &mut self.frozen {
            None => live,
            Some(frame) => frame.get_or_insert(live).clone(),
        }
    }

    pub fn view_options(&self) -> ViewOptions {
        ViewOptions {
            title: self.title.clone(),
            selected: self.selected,
            bytes: self.bytes,
            grid: false,
            paused: self.frozen.is_some(),
        }
    }
}
