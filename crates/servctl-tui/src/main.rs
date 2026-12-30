//! servctl-tui interactive entry point.
//!
//! Thin wrapper around the servctl-tui library.

fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(servctl_tui::run())
}
