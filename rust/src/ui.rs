//! Messages and progress bars for the person who runs a command, on stderr.

mod progress;

use std::fmt::Display;
use std::io::{Result as IoResult, Write, stderr};

use anstream::eprintln;
use anstyle::{AnsiColor, Style};
use tracing::level_filters::LevelFilter;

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

    /// Prints `message` as an error.
    pub fn error(&self, message: impl Display) {
        self.print(format_args!("{ERROR}Error:{ERROR:#} {message}"));
    }

    /// Prints `message` as a warning.
    pub fn warning(&self, message: impl Display) {
        self.print(format_args!("{WARNING}Warning:{WARNING:#} {message}"));
    }

    /// Prints `message`.
    pub fn info(&self, message: impl Display) {
        if self.verbosity >= LevelFilter::INFO {
            self.print(message);
        }
    }

    /// Prints `message` if `-v` was given.
    pub fn verbose(&self, message: impl Display) {
        if self.verbosity >= LevelFilter::DEBUG {
            self.print(message);
        }
    }

    /// Returns a progress bar for `total` steps, or a count of steps when the total
    /// is unknown.
    pub fn progress(&self, total: Option<usize>) -> Progress {
        self.bars.add(total)
    }

    /// Returns a writer of log lines on stderr.
    pub fn log_writer(&self) -> LogWriter {
        LogWriter {
            bars: self.bars.clone(),
        }
    }

    /// Prints `line` on stderr, above the progress bar if one is shown.
    fn print(&self, line: impl Display) {
        self.bars.suspend(|| eprintln!("{line}"));
    }
}

/// Writes log lines on stderr, above the progress bar if one is shown. Each call
/// to `write` writes all the bytes it receives.
#[derive(Debug)]
pub struct LogWriter {
    bars: Bars,
}

impl Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> IoResult<usize> {
        self.bars.suspend(|| stderr().write_all(bytes))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> IoResult<()> {
        stderr().flush()
    }
}
