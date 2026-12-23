//! Messages and progress bars for the person who runs a command, on stderr.

mod progress;
mod prompt;

use std::fmt::Display;
use std::io::{Result as IoResult, Write, stderr, stdin};

use anstream::{eprint, eprintln};
use anstyle::{AnsiColor, Style};
use tracing::level_filters::LevelFilter;

use crate::error::{Cause, Error};
use crate::ui::progress::Bars;
pub use crate::ui::progress::Progress;

const ERROR: Style = AnsiColor::Red.on_default();

const WARNING: Style = AnsiColor::Yellow.on_default();

/// Prints `error` on stderr. A usage error is printed as clap formats it, and an
/// aborted command prints `Aborted!` alone, as in Python.
pub fn print_error(error: &Error) {
    match error.cause() {
        Cause::Usage(usage) => {
            let _ = usage.print();
        }
        Cause::Aborted => eprintln!("{error}"),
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

    /// Prints `text`, on one line, as a heading.
    pub fn heading(&self, text: &str) {
        self.info(underlined(text));
    }

    /// Prints `message` if `-v` was given.
    pub fn verbose(&self, message: impl Display) {
        if self.verbosity >= LevelFilter::DEBUG {
            self.print(message);
        }
    }

    /// Asks for a secret after `{text}: ` and returns the first line that is not
    /// empty, or `None` at the end of the input. As with Python's getpass, the
    /// prompt is on the terminal of the process and what is typed is hidden, even
    /// if stdin or stderr is redirected. Without a terminal, the prompt is on stderr
    /// and a line of stdin is read, so the prompt works in pipes.
    pub fn prompt_hidden(&self, text: &str) -> IoResult<Option<String>> {
        let hidden = prompt::has_terminal();
        loop {
            let line = self.bars.suspend(|| {
                if hidden {
                    return prompt::read_hidden_line(&format!("{text}: "));
                }
                eprint!("{text}: ");
                stderr().flush()?;
                let line = prompt::read_line(&mut stdin().lock())?;
                // A line read from a pipe ends no line on stderr: Python ends it,
                // but not at the end of the input.
                if line.is_some() {
                    eprintln!();
                }
                Ok(line)
            })?;
            match line {
                Some(line) if line.is_empty() => continue,
                line => return Ok(line),
            }
        }
    }

    /// Asks `question` on stderr and returns whether the answer on stdin is yes. An
    /// empty answer and the end of the input are a no. Any other answer than yes or
    /// no is asked again.
    pub fn confirm(&self, question: &str) -> IoResult<bool> {
        loop {
            let line = self.bars.suspend(|| {
                eprint!("{question} [y/N]: ");
                stderr().flush()?;
                prompt::read_line(&mut stdin().lock())
            })?;
            let answer = line.unwrap_or_default().trim().to_lowercase();
            match answer.as_str() {
                "y" | "yes" => return Ok(true),
                "" | "n" | "no" => return Ok(false),
                _ => self.error("invalid input"),
            }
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

/// Returns `text`, on one line, with a line of dashes under it.
pub fn underlined(text: &str) -> String {
    format!("{text}\n{}", "-".repeat(text.chars().count()))
}
