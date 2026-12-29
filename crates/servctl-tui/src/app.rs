//! Interactive TUI application state and rendering for servctl-tui (M3-01).
//!
//! The TUI is a read-only composition layer at this stage: it renders the same
//! operation identifiers as the CLI and never executes mutations itself.

use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
};

/// One read-only operation entry shown in the TUI list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationItem {
    pub id: &'static str,
    pub summary: &'static str,
}

/// Read-only operations mirrored from the CLI contract (M3-01 composition).
pub const OPERATIONS: &[OperationItem] = &[
    OperationItem {
        id: "system info",
        summary: "read-only system information",
    },
    OperationItem {
        id: "packages status",
        summary: "read-only package status",
    },
    OperationItem {
        id: "doctor",
        summary: "read-only diagnostics",
    },
];

/// Interactive application state.
#[derive(Debug)]
pub struct App {
    pub version: String,
    pub selected: usize,
    pub quit: bool,
    pub status: String,
}

impl App {
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            selected: 0,
            quit: false,
            status: String::new(),
        }
    }

    pub fn next(&mut self) {
        if self.selected + 1 < OPERATIONS.len() {
            self.selected += 1;
        }
    }

    pub fn previous(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    /// Handle one key; returns true when the application should exit.
    pub fn handle_key(&mut self, key: Key) -> bool {
        match key {
            Key::Quit => self.quit = true,
            Key::Next => self.next(),
            Key::Previous => self.previous(),
            Key::Select => {
                let item = &OPERATIONS[self.selected];
                self.status = format!(
                    "run '{}' with the servctl CLI for JSON output; TUI execution comes in M3-02",
                    item.id
                );
            }
            Key::Other => {}
        }
        self.quit
    }

    pub fn render(&self, frame: &mut Frame, list_state: &mut ListState) {
        let area = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(3),
        ])
        .split(frame.area());
        let header = Paragraph::new(format!("servctl-tui {}", self.version))
            .style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
            .block(Block::default().borders(Borders::ALL).title("servctl"));
        frame.render_widget(header, area[0]);
        let items: Vec<ListItem> = OPERATIONS
            .iter()
            .map(|item| ListItem::new(format!("{} — {}", item.id, item.summary)))
            .collect();
        let list = List::new(items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Read-only operations"),
            )
            .highlight_style(
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            );
        list_state.select(Some(self.selected));
        frame.render_stateful_widget(list, area[1], list_state);
        let footer_text = if self.status.is_empty() {
            "Up/Down move · Enter select · q/Esc quit".to_string()
        } else {
            self.status.clone()
        };
        let footer =
            Paragraph::new(footer_text).block(Block::default().borders(Borders::ALL).title("help"));
        frame.render_widget(footer, area[2]);
    }
}

/// Normalized key actions understood by the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Quit,
    Next,
    Previous,
    Select,
    Other,
}

impl Key {
    /// Map a crossterm key event to an application action.
    pub fn from_crossterm(key: crossterm::event::KeyEvent) -> Self {
        use crossterm::event::{KeyCode, KeyModifiers};
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => Self::Quit,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => Self::Quit,
            KeyCode::Down | KeyCode::Char('j') => Self::Next,
            KeyCode::Up | KeyCode::Char('k') => Self::Previous,
            KeyCode::Enter => Self::Select,
            _ => Self::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    fn render_to_string(app: &App) -> String {
        let backend = TestBackend::new(60, 16);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = ListState::default();
        terminal
            .draw(|frame| app.render(frame, &mut state))
            .unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer.content().iter().map(|cell| cell.symbol()).collect()
    }

    #[test]
    fn renders_version_and_read_only_operations() {
        let app = App::new("0.1.0");
        let text = render_to_string(&app);
        assert!(
            text.contains("servctl-tui 0.1.0"),
            "missing version: {text}"
        );
        assert!(text.contains("system info"), "missing operation: {text}");
        assert!(
            text.contains("packages status"),
            "missing operation: {text}"
        );
        assert!(text.contains("doctor"), "missing operation: {text}");
    }

    #[test]
    fn navigation_clamps_and_select_shows_cli_hint() {
        let mut app = App::new("0.1.0");
        app.previous();
        assert_eq!(app.selected, 0);
        app.next();
        app.next();
        assert_eq!(app.selected, 2);
        app.next();
        assert_eq!(app.selected, 2, "selection must not exceed the list");
        assert!(!app.handle_key(Key::Select));
        assert!(app.status.contains("servctl CLI"), "missing CLI hint");
        assert!(app.status.contains("doctor"), "wrong operation selected");
    }

    #[test]
    fn quit_keys_exit_the_application() {
        let mut app = App::new("0.1.0");
        assert!(app.handle_key(Key::Quit));
        assert!(app.quit);
    }

    #[test]
    fn crossterm_keys_map_to_actions() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        assert_eq!(Key::from_crossterm(key(KeyCode::Char('q'))), Key::Quit);
        assert_eq!(Key::from_crossterm(key(KeyCode::Esc)), Key::Quit);
        assert_eq!(Key::from_crossterm(key(KeyCode::Down)), Key::Next);
        assert_eq!(Key::from_crossterm(key(KeyCode::Char('k'))), Key::Previous);
        assert_eq!(Key::from_crossterm(key(KeyCode::Enter)), Key::Select);
        assert_eq!(Key::from_crossterm(key(KeyCode::F(1))), Key::Other);
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(Key::from_crossterm(ctrl_c), Key::Quit);
    }
}
