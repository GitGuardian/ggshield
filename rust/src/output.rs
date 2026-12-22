//! The result of a command, written to stdout, to a file, or to stderr for a
//! program that reads it there.
//!
//! Messages for the person who runs the command are not results. They go to stderr
//! through [`crate::ui`].

use std::env;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write, stderr, stdout};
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
    target: Target,
}

/// The destination of an [`Output`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Target {
    #[default]
    Stdout,
    /// A file whose content the result replaces.
    Replace(PathBuf),
    /// A file that the result is added to.
    Append(PathBuf),
    /// For a result that a program reads from stderr, such as a git server.
    Stderr,
}

impl Output {
    /// Returns the output to `file`, or to stdout when there is no file. A file is
    /// replaced.
    pub fn new(file: Option<PathBuf>) -> Self {
        let target = match file {
            Some(path) => Target::Replace(path),
            None => Target::Stdout,
        };
        Self { target }
    }

    /// Returns the output that adds to the end of `file`, which can be a pipe, and
    /// creates it if it does not exist.
    pub fn from_file_to_append(file: PathBuf) -> Self {
        Self {
            target: Target::Append(file),
        }
    }

    /// Returns the output to stderr.
    pub fn stderr() -> Self {
        Self {
            target: Target::Stderr,
        }
    }

    /// Writes `text`. Colors are left out of a file and of a stdout or stderr that
    /// is not a terminal. Text added to a file is written as given, without a line
    /// break before it. A stdout or stderr closed by its reader is not an error.
    pub fn text(&self, text: &str) -> Result<(), Error> {
        match &self.target {
            Target::Replace(path) => {
                write_with(path, strip_str(text).to_string(), &WriteOptions::output())?
            }
            Target::Append(path) => {
                // Opened without `gg_fs`, which refuses a pipe such as `/dev/stdout`.
                let written = OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(path)
                    .and_then(|mut file| file.write_all(strip_str(text).to_string().as_bytes()));
                if let Err(error) = written {
                    return Err(Error::from(Cause::Output(error))
                        .context(format!("Could not write to {}.", path.display())));
                }
            }
            Target::Stdout => write_line(AutoStream::auto(stdout()), text)?,
            Target::Stderr => write_line(AutoStream::auto(stderr()), text)?,
        }
        Ok(())
    }

    /// Writes `value` as one line of JSON.
    pub fn json(&self, value: &impl Serialize) -> Result<(), Error> {
        let text = serde_json::to_string(value).map_err(|_| Error::from(Cause::Internal))?;
        self.text(&text)
    }
}

/// Writes `text` and a newline to `stream`. A stream closed by its reader is not
/// an error.
fn write_line(mut stream: impl Write, text: &str) -> Result<(), Error> {
    match writeln!(stream, "{text}").and_then(|()| stream.flush()) {
        Err(error) if error.kind() != ErrorKind::BrokenPipe => Err(Cause::Output(error).into()),
        _ => Ok(()),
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
