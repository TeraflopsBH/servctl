//! Interactive TUI application state and rendering for servctl-tui (M3-01/02).
//!
//! The TUI is a composition layer over the schema-1 core types: it renders the
//! same typed plans, errors, phases, and outcomes as the CLI and never executes
//! mutations itself.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
};
use servctl_backends::{
    AccountsBackend, HostnameBackend, NetworkBackend, PackageStatusBackend, StorageBackend,
    SystemInfoBackend, SystemdBackend,
};
use servctl_core::{
    Capability, FileOperationStore, FileStatePaths, LocalReadContext, OperationStore, ReadBackends,
    ReadEngine, ReadOperation, ReadOutput, ServctlError,
};
use servctl_modules::{
    AccountsModule, NetworkModule, PackagesModule, ServicesModule, StorageModule, SystemModule,
};

use crate::render::{error_lines, plan_detail, record_lines};

/// One operation entry shown in the TUI list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationItem {
    pub id: &'static str,
    pub summary: &'static str,
}

/// Operations mirrored from the CLI contract. Mutation entries only preview
/// plans or read state; the TUI never executes mutations itself.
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
    OperationItem {
        id: "system hostname set",
        summary: "typed plan preview with confirmation (no mutation)",
    },
    OperationItem {
        id: "operations history",
        summary: "read-only durable operation records",
    },
    OperationItem {
        id: "system services",
        summary: "read-only systemd service unit inspection",
    },
    OperationItem {
        id: "accounts directory",
        summary: "read-only passwd and group account inspection",
    },
    OperationItem {
        id: "network interfaces",
        summary: "read-only interface and address inspection",
    },
    OperationItem {
        id: "network routes",
        summary: "read-only routing table inspection",
    },
    OperationItem {
        id: "network dns",
        summary: "read-only resolver configuration inspection",
    },
    OperationItem {
        id: "storage block devices",
        summary: "read-only block device and filesystem inspection",
    },
    OperationItem {
        id: "storage mounts",
        summary: "read-only mount table inspection",
    },
    OperationItem {
        id: "storage swaps",
        summary: "read-only swap area inspection",
    },
];

/// Map a read-only operation list index to its shared read-engine operation.
/// Mutation and composition entries return `None` and keep their existing
/// preview/history/CLI-hint behavior.
fn read_operation_for_index(index: usize) -> Option<ReadOperation> {
    match index {
        0 => Some(ReadOperation::SystemInfo),
        1 => Some(ReadOperation::PackagesStatus),
        5 => Some(ReadOperation::SystemServices),
        6 => Some(ReadOperation::Accounts),
        7 => Some(ReadOperation::NetworkInterfaces),
        8 => Some(ReadOperation::NetworkRoutes),
        9 => Some(ReadOperation::NetworkDns),
        10 => Some(ReadOperation::StorageBlockDevices),
        11 => Some(ReadOperation::StorageMounts),
        12 => Some(ReadOperation::StorageSwaps),
        _ => None,
    }
}

/// Execute one read operation through the same module and backend registries
/// the CLI uses, with a local read context granting read capabilities.
fn execute_read(operation: ReadOperation) -> Result<ReadOutput, ServctlError> {
    let mut modules = servctl_core::ModuleRegistry::new();
    for descriptor in [
        SystemModule::descriptor(),
        PackagesModule::descriptor(),
        ServicesModule::descriptor(),
        AccountsModule::descriptor(),
        NetworkModule::descriptor(),
        StorageModule::descriptor(),
    ] {
        modules.register(descriptor)?;
    }
    let mut backends = servctl_core::BackendRegistry::new();
    for descriptor in [
        SystemInfoBackend::descriptor(),
        PackageStatusBackend::descriptor(),
        SystemdBackend::descriptor(),
        AccountsBackend::descriptor(),
        NetworkBackend::descriptor(),
        StorageBackend::descriptor(),
    ] {
        backends.register(descriptor)?;
    }
    let engine = ReadEngine::new(modules, backends);
    let system = SystemInfoBackend::new();
    let packages = PackageStatusBackend::new();
    let services = SystemdBackend::new();
    let accounts = AccountsBackend::new();
    let network = NetworkBackend::new();
    let storage = StorageBackend::new();
    let context = LocalReadContext::new(
        ReadBackends {
            system: &system,
            packages: &packages,
            services: &services,
            accounts: &accounts,
            network: &network,
            storage: &storage,
        },
        [Capability::SystemRead, Capability::PackagesRead],
    );
    engine.execute(operation, &context)
}

/// Which screen the application currently shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    List,
    Detail,
    Input,
}

/// Normalized key actions for the list view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Quit,
    Next,
    Previous,
    Select,
    Other,
}

impl Key {
    /// Map a crossterm key event to a list-view action.
    pub fn from_crossterm(key: KeyEvent) -> Self {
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

/// Interactive application state.
#[derive(Debug)]
pub struct App {
    pub version: String,
    pub selected: usize,
    pub quit: bool,
    pub status: String,
    pub view: View,
    pub detail_title: String,
    pub detail_lines: Vec<String>,
    pub input: String,
}

impl App {
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            selected: 0,
            quit: false,
            status: String::new(),
            view: View::List,
            detail_title: String::new(),
            detail_lines: Vec::new(),
            input: String::new(),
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

    /// Handle one crossterm key event for the current view; returns true when
    /// the application should exit.
    pub fn handle_key_event(&mut self, key: KeyEvent) -> bool {
        match self.view {
            View::List => match Key::from_crossterm(key) {
                Key::Quit => self.quit = true,
                Key::Next => self.next(),
                Key::Previous => self.previous(),
                Key::Select => self.select(),
                Key::Other => {}
            },
            View::Detail => match key.code {
                KeyCode::Esc => self.view = View::List,
                KeyCode::Char('q') => self.quit = true,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.quit = true;
                }
                _ => {}
            },
            View::Input => match key.code {
                KeyCode::Esc => {
                    self.input.clear();
                    self.view = View::List;
                }
                KeyCode::Enter => self.submit_plan(),
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Char(c) if c.is_ascii_alphanumeric() || c == '-' || c == '.' => {
                    self.input.push(c);
                }
                _ => {}
            },
        }
        self.quit
    }

    fn select(&mut self) {
        match self.selected {
            3 => {
                self.input.clear();
                self.view = View::Input;
            }
            4 => self.show_history(),
            index => {
                if let Some(operation) = read_operation_for_index(index) {
                    self.run_read(operation);
                } else {
                    let item = &OPERATIONS[self.selected];
                    self.status = format!("run '{}' with the servctl CLI for JSON output", item.id);
                }
            }
        }
    }

    /// Execute a read-only operation through the same read engine the CLI
    /// uses and render its typed output as JSON in the detail view. The TUI
    /// still never executes mutations itself.
    fn run_read(&mut self, operation: ReadOperation) {
        self.detail_title = operation.id().to_string();
        self.detail_lines = match execute_read(operation) {
            Ok(output) => vec![
                serde_json::to_string_pretty(&output)
                    .unwrap_or_else(|error| format!("unable to render output: {error}")),
            ],
            Err(error) => error_lines(&error),
        };
        self.view = View::Detail;
    }

    /// Render the read-only durable operation history through the same core
    /// store the CLI uses, preserving its exact success/error split.
    fn show_history(&mut self) {
        let mut store = FileOperationStore::new(FileStatePaths::default());
        self.detail_title = "operations history".to_string();
        self.detail_lines = match store.list_operations() {
            Ok(records) if records.is_empty() => vec!["no operation records".to_string()],
            Ok(records) => records.iter().flat_map(record_lines).collect(),
            Err(error) => error_lines(&error),
        };
        self.view = View::Detail;
    }

    /// Build and render a typed hostname plan through the same backend the
    /// CLI uses; planning errors render exactly like CLI error envelopes.
    fn submit_plan(&mut self) {
        let desired = std::mem::take(&mut self.input);
        self.detail_title = format!("plan preview: system hostname set {desired}");
        let backend = HostnameBackend::new();
        self.detail_lines = plan_detail(backend.plan_set(&desired));
        self.view = View::Detail;
    }

    pub fn render(&self, frame: &mut Frame, list_state: &mut ListState) {
        match self.view {
            View::List => self.render_list(frame, list_state),
            View::Detail => {
                let area = Layout::vertical([Constraint::Min(3), Constraint::Length(3)])
                    .split(frame.area());
                let detail = Paragraph::new(self.detail_lines.join("\n")).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(self.detail_title.clone()),
                );
                frame.render_widget(detail, area[0]);
                let footer = Paragraph::new("Esc back · q quit")
                    .block(Block::default().borders(Borders::ALL).title("help"));
                frame.render_widget(footer, area[1]);
            }
            View::Input => {
                let area = Layout::vertical([Constraint::Length(3), Constraint::Length(3)])
                    .split(frame.area());
                let input = Paragraph::new(format!("hostname: {}_", self.input)).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title("system hostname set — plan preview (no mutation)"),
                );
                frame.render_widget(input, area[0]);
                let footer = Paragraph::new("Enter preview · Esc cancel")
                    .block(Block::default().borders(Borders::ALL).title("help"));
                frame.render_widget(footer, area[1]);
            }
        }
    }

    fn render_list(&self, frame: &mut Frame, list_state: &mut ListState) {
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
            .block(Block::default().borders(Borders::ALL).title("Operations"))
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

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn render_to_string(app: &App) -> String {
        let backend = TestBackend::new(70, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = ListState::default();
        terminal
            .draw(|frame| app.render(frame, &mut state))
            .unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer.content().iter().map(|cell| cell.symbol()).collect()
    }

    #[test]
    fn renders_version_and_operations() {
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
        assert!(
            text.contains("system hostname set"),
            "missing plan preview: {text}"
        );
        assert!(
            text.contains("operations history"),
            "missing history: {text}"
        );
    }

    #[test]
    fn navigation_clamps_and_select_shows_cli_hint() {
        let mut app = App::new("0.1.0");
        app.previous();
        assert_eq!(app.selected, 0);
        for _ in 0..20 {
            app.next();
        }
        assert_eq!(app.selected, OPERATIONS.len() - 1, "selection must clamp");
        // Doctor remains a composition entry without a read operation, so it
        // keeps the CLI hint instead of executing through the read engine.
        app.selected = 2;
        app.handle_key_event(key(KeyCode::Enter));
        assert!(app.status.contains("servctl CLI"), "missing CLI hint");
        assert!(app.status.contains("doctor"), "wrong operation selected");
    }

    #[test]
    fn read_operation_selection_executes_through_shared_engine() {
        let mut app = App::new("0.1.0");
        app.selected = 0; // system info
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Detail);
        assert_eq!(app.detail_title, "system.info");
        let rendered = app.detail_lines.join("\n");
        assert!(
            rendered.contains("\"hostname\""),
            "missing output: {rendered}"
        );
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
    }

    #[test]
    fn read_operation_mapping_covers_every_read_entry() {
        for (index, expected) in [
            (0, ReadOperation::SystemInfo),
            (1, ReadOperation::PackagesStatus),
            (5, ReadOperation::SystemServices),
            (6, ReadOperation::Accounts),
            (7, ReadOperation::NetworkInterfaces),
            (8, ReadOperation::NetworkRoutes),
            (9, ReadOperation::NetworkDns),
            (10, ReadOperation::StorageBlockDevices),
            (11, ReadOperation::StorageMounts),
            (12, ReadOperation::StorageSwaps),
        ] {
            assert_eq!(read_operation_for_index(index), Some(expected));
        }
        for index in [2, 3, 4, OPERATIONS.len()] {
            assert_eq!(read_operation_for_index(index), None);
        }
    }

    #[test]
    fn quit_keys_exit_the_application() {
        let mut app = App::new("0.1.0");
        assert!(app.handle_key_event(key(KeyCode::Char('q'))));
        assert!(app.quit);
        let mut app = App::new("0.1.0");
        assert!(app.handle_key_event(key(KeyCode::Esc)));
        assert!(app.quit);
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        let mut app = App::new("0.1.0");
        assert!(app.handle_key_event(ctrl_c));
        assert!(app.quit);
    }

    #[test]
    fn crossterm_keys_map_to_actions() {
        assert_eq!(Key::from_crossterm(key(KeyCode::Char('q'))), Key::Quit);
        assert_eq!(Key::from_crossterm(key(KeyCode::Esc)), Key::Quit);
        assert_eq!(Key::from_crossterm(key(KeyCode::Down)), Key::Next);
        assert_eq!(Key::from_crossterm(key(KeyCode::Char('k'))), Key::Previous);
        assert_eq!(Key::from_crossterm(key(KeyCode::Enter)), Key::Select);
        assert_eq!(Key::from_crossterm(key(KeyCode::F(1))), Key::Other);
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(Key::from_crossterm(ctrl_c), Key::Quit);
    }

    #[test]
    fn hostname_set_opens_input_and_escape_cancels() {
        let mut app = App::new("0.1.0");
        app.selected = 3;
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Input);
        app.handle_key_event(key(KeyCode::Char('a')));
        app.handle_key_event(key(KeyCode::Char('-')));
        app.handle_key_event(key(KeyCode::Char('1')));
        assert_eq!(app.input, "a-1");
        app.handle_key_event(key(KeyCode::Backspace));
        assert_eq!(app.input, "a-");
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
        assert!(app.input.is_empty());
    }

    #[test]
    fn plan_preview_renders_detail_and_escape_returns() {
        let mut app = App::new("0.1.0");
        app.selected = 3;
        app.handle_key_event(key(KeyCode::Enter));
        for c in "servctl-test".chars() {
            app.handle_key_event(key(KeyCode::Char(c)));
        }
        app.handle_key_event(key(KeyCode::Enter));
        // Whether planning succeeds or returns the host's state error, the
        // detail view must render typed content and return to the list.
        assert_eq!(app.view, View::Detail);
        assert!(!app.detail_lines.is_empty());
        let text = render_to_string(&app);
        assert!(
            text.contains("plan preview"),
            "missing detail title: {text}"
        );
        app.handle_key_event(key(KeyCode::Esc));
        assert_eq!(app.view, View::List);
    }

    #[test]
    fn history_opens_detail_view() {
        let mut app = App::new("0.1.0");
        app.selected = 4;
        app.handle_key_event(key(KeyCode::Enter));
        assert_eq!(app.view, View::Detail);
        assert!(!app.detail_lines.is_empty());
        let text = render_to_string(&app);
        assert!(text.contains("operations history"), "missing title: {text}");
    }

    #[test]
    fn detail_view_renders_typed_lines() {
        let mut app = App::new("0.1.0");
        app.view = View::Detail;
        app.detail_title = "typed detail".to_string();
        app.detail_lines = vec!["phase: recovery_required".to_string()];
        let text = render_to_string(&app);
        assert!(text.contains("typed detail"), "missing title: {text}");
        assert!(
            text.contains("phase: recovery_required"),
            "missing line: {text}"
        );
    }
}
