//! The result of a command, written to stdout or to a file.
//!
//! Messages for the person who runs the command are not results. They go to stderr
//! through [`crate::ui`].

use std::env;
use std::io::{ErrorKind, Write, stdout};
use std::path::{Path, PathBuf};

use anstream::AutoStream;
use anstream::adapter::strip_str;
use anstyle::{AnsiColor, Style};
use clap::{Args, ValueEnum};
use gg_fs::{WriteOptions, write_with};
use serde::Serialize;
use terminal_size::{Width, terminal_size_of};

use crate::error::{Cause, Error};

/// The terminal width used when it cannot be found.
const DEFAULT_TERMINAL_WIDTH: usize = 80;

/// The format of the result of a command that prints text or JSON.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum Format {
    #[default]
    Text,
    Json,
}

/// The options that select the format of the result of a command that prints text
/// or JSON. A command flattens them into its own arguments.
#[derive(Debug, Default, Args)]
pub struct FormatArgs {
    /// Shorthand for `--format json`.
    #[arg(long, overrides_with = "format")]
    pub json: bool,
    /// Format to use for the output.
    #[arg(long, value_enum, overrides_with = "json")]
    pub format: Option<Format>,
}

impl FormatArgs {
    /// Returns the format these options select, text if none is given.
    pub fn format(&self) -> Format {
        if self.json {
            Format::Json
        } else {
            self.format.unwrap_or_default()
        }
    }
}

/// Where a command writes its result: a file, or stdout by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    file: Option<PathBuf>,
}

impl Output {
    /// Returns the output to `file`, or to stdout when there is no file.
    pub fn new(file: Option<PathBuf>) -> Self {
        Self { file }
    }

    /// Writes `text`. Colors are left out of a file and of a stdout that is not a
    /// terminal. A stdout closed by its reader is not an error.
    pub fn text(&self, text: &str) -> Result<(), Error> {
        match &self.file {
            Some(path) => write_with(path, strip_str(text).to_string(), &WriteOptions::output())?,
            None => {
                let mut stdout = AutoStream::auto(stdout());
                match writeln!(stdout, "{text}").and_then(|()| stdout.flush()) {
                    Err(error) if error.kind() != ErrorKind::BrokenPipe => {
                        return Err(Cause::Output(error).into());
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Writes `value` as one line of JSON.
    pub fn json(&self, value: &impl Serialize) -> Result<(), Error> {
        let text = serde_json::to_string(value).map_err(|_| Error::from(Cause::Internal))?;
        self.text(&text)
    }
}

/// Returns `text` in `style`.
pub fn styled(text: &str, style: Style) -> String {
    format!("{style}{text}{style:#}")
}

/// Returns `path` in bold yellow, as a result line shows a file it wrote.
pub fn styled_path(path: &Path) -> String {
    styled(
        &path.display().to_string(),
        Style::new().fg_color(Some(AnsiColor::Yellow.into())).bold(),
    )
}

/// Returns `singular` if `count` is 1, and `plural` otherwise.
pub fn pluralize<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

/// Returns the width of the terminal: `COLUMNS`, else the width of the terminal
/// of the standard output, else 80.
pub fn terminal_width() -> usize {
    env::var("COLUMNS")
        .ok()
        .and_then(|columns| columns.parse().ok())
        .or_else(|| terminal_size_of(stdout()).map(|(Width(width), _)| usize::from(width)))
        .filter(|width| *width > 0)
        .unwrap_or(DEFAULT_TERMINAL_WIDTH)
}
