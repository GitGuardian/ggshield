//! Messages and progress bars for the person who runs a command, on stderr.

mod progress;

use std::fmt::Display;

use anstream::eprintln;
use anstyle::{AnsiColor, Style};
use log::LevelFilter;

use crate::error::{Cause, Error};
use crate::ui::progress::Bars;
pub use crate::ui::progress::Progress;

const ERROR: Style = AnsiColor::Red.on_default();

const WARNING: Style = AnsiColor::Yellow.on_default();

/// Prints `error` on stderr. A usage error is printed as clap formats it.
pub fn print_error(error: &Error) {
    match error.cause() {
        Cause::Usage(usage) => {
            let _ = usage.print();
        }
        _ => eprintln!("{ERROR}Error:{ERROR:#} {error}"),
    }
}

/// Prints messages and shows progress bars on stderr.
///
/// One value exists for the process. Code that prints a message or shows progress
/// receives it.
#[derive(Debug, Clone)]
pub struct Ui {
    verbosity: LevelFilter,
    /// The progress bars. Messages are printed above them.
    bars: Bars,
}

impl Ui {
    /// Returns the interface that shows messages up to `verbosity`.
    pub fn new(verbosity: LevelFilter) -> Self {
        Self {
            verbosity,
            bars: Bars::new(),
        }
    }

    /// Prints `message` as a warning.
    #[allow(dead_code, reason = "no warning is printed yet")]
    pub fn warning(&self, message: impl Display) {
        self.print(format_args!("{WARNING}Warning:{WARNING:#} {message}"));
    }

    /// Prints `message`.
    pub fn info(&self, message: impl Display) {
        if self.verbosity >= LevelFilter::Info {
            self.print(message);
        }
    }

    /// Prints `message` if `-v` was given.
    pub fn verbose(&self, message: impl Display) {
        if self.verbosity >= LevelFilter::Debug {
            self.print(message);
        }
    }

    /// Returns a progress bar for `total` steps, or a count of steps when the total
    /// is unknown.
    pub fn progress(&self, total: Option<usize>) -> Progress {
        self.bars.add(total)
    }

    /// Prints `line` on stderr, above the progress bar if one is shown.
    fn print(&self, line: impl Display) {
        self.bars.suspend(|| eprintln!("{line}"));
    }
}
