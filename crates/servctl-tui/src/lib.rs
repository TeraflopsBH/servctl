//! servctl-tui interactive TUI library.
//!
//! No-argument interactive TUI with terminal restoration on every exit path
//! and a plain-message non-TTY fallback that never emits escape sequences.

mod app;
mod render;

use std::io::{IsTerminal, Stdout};

use app::App;
use crossterm::{
    event::{self, Event},
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{Terminal, backend::CrosstermBackend, widgets::ListState};

/// Non-TTY fallback requires both streams to be terminals; any other
/// combination gets the plain-message fallback instead of the TUI.
pub fn non_tty_fallback_required(stdin_terminal: bool, stdout_terminal: bool) -> bool {
    !(stdin_terminal && stdout_terminal)
}

/// Restore the terminal to its original mode; safe to call more than once.
fn restore_terminal() {
    let _ = terminal::disable_raw_mode();
    let _ = crossterm::execute!(
        std::io::stdout(),
        LeaveAlternateScreen,
        crossterm::cursor::Show
    );
}

fn run_interactive() -> std::io::Result<()> {
    terminal::enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    crossterm::execute!(stdout, EnterAlternateScreen, crossterm::cursor::Hide)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    // Restore the terminal on every return path, including errors and panics
    // after this point (the panic hook is installed by run() before this runs).
    let result = run_app(&mut terminal);
    restore_terminal();
    result
}

fn run_app(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> std::io::Result<()> {
    let mut app = App::new(env!("CARGO_PKG_VERSION"));
    let mut list_state = ListState::default();
    while !app.quit {
        terminal.draw(|frame| app.render(frame, &mut list_state))?;
        if let Event::Key(key) = event::read()? {
            app.handle_key_event(key);
        }
    }
    Ok(())
}

/// Run the interactive TUI. Returns an exit code.
///
/// If stdin/stdout are not both terminals, prints a fallback message and
/// returns exit code 2. Installs a panic hook to restore the terminal.
pub fn run() -> u8 {
    let fallback = non_tty_fallback_required(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    );
    if fallback {
        eprintln!(
            "servctl-tui requires an interactive terminal; \
             use the servctl CLI for non-interactive JSON output"
        );
        return 2;
    }
    // Restore the terminal even if the application panics.
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        previous_hook(info);
    }));
    match run_interactive() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("servctl-tui: {error}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::non_tty_fallback_required;

    #[test]
    fn fallback_requires_both_streams_to_be_terminals() {
        assert!(!non_tty_fallback_required(true, true));
        assert!(non_tty_fallback_required(false, true));
        assert!(non_tty_fallback_required(true, false));
        assert!(non_tty_fallback_required(false, false));
    }
}
