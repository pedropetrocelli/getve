mod controller;
mod dialogs;
mod mapper;
mod tray;

#[allow(clippy::all, unused_imports)]
mod ui {
    slint::include_modules!();
}

use std::sync::Arc;

use anyhow::{Context, Result};
use getve_core::GetVeService;
use slint::ComponentHandle;
use tokio::runtime::Runtime;

const APP_ID: &str = "io.github.pedropetrocelli.getve";

#[derive(Debug, Clone, PartialEq, Eq)]
enum GuiCliAction {
    Run { start_minimized: bool },
    Help,
    Version,
}

fn parse_gui_args<I, S>(args: I) -> GuiCliAction
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut start_minimized = false;
    for arg in args {
        match arg.as_ref() {
            "--minimized" => start_minimized = true,
            "-h" | "--help" => return GuiCliAction::Help,
            "-V" | "--version" => return GuiCliAction::Version,
            _ => {}
        }
    }
    GuiCliAction::Run { start_minimized }
}

fn main() -> Result<()> {
    let start_minimized = match parse_gui_args(std::env::args().skip(1)) {
        GuiCliAction::Run { start_minimized } => start_minimized,
        GuiCliAction::Help => {
            println!(
                "Usage: getve-gui [--minimized] [-h|--help] [-V|--version]\n\n\
                 Options:\n  --minimized    Start hidden in the system tray when enabled and available"
            );
            return Ok(());
        }
        GuiCliAction::Version => {
            println!("getve-gui {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
    };

    let runtime = Arc::new(Runtime::new().context("failed to initialize Tokio runtime")?);
    let service = Arc::new(GetVeService::from_env().context("failed to initialize GetVeService")?);

    let window = ui::MainWindow::new().context("failed to create GetVe main window")?;
    slint::set_xdg_app_id(APP_ID).context("failed to set XDG application ID")?;
    let should_show_window = controller::attach(&window, service, runtime, start_minimized)?;
    if should_show_window {
        window.show().context("failed to show GetVe main window")?;
    }
    slint::run_event_loop_until_quit().context("Slint event loop exited with error")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_gui_args_handles_minimized_help_and_version() {
        assert_eq!(
            parse_gui_args::<[&str; 0], _>([]),
            GuiCliAction::Run {
                start_minimized: false
            }
        );
        assert_eq!(
            parse_gui_args(["--minimized"]),
            GuiCliAction::Run {
                start_minimized: true
            }
        );
        assert_eq!(
            parse_gui_args(["--unknown-launcher-flag", "--minimized"]),
            GuiCliAction::Run {
                start_minimized: true
            }
        );
        assert_eq!(parse_gui_args(["--help"]), GuiCliAction::Help);
        assert_eq!(parse_gui_args(["-h"]), GuiCliAction::Help);
        assert_eq!(parse_gui_args(["--version"]), GuiCliAction::Version);
        assert_eq!(parse_gui_args(["-V"]), GuiCliAction::Version);
    }
}
