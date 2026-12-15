//! The log lines of the process, on stderr or in a file.

use std::sync::Mutex;

use gg_fs::{Access, File, OpenOptions};
use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::layer;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::LogOutput;
use crate::error::Error;
use crate::ui::Ui;

/// Starts writing the log lines of the process to `output`. Lines for stderr are
/// printed through `ui`. Lines for a file are added at its end.
///
/// This crate logs at all levels. Dependencies log up to the debug level, because
/// at the trace level the HTTP client logs whole requests, with the token and the
/// scanned content.
pub fn write_log_lines(output: &LogOutput, ui: &Ui) -> Result<(), Error> {
    let writer = match output {
        LogOutput::Stderr => {
            let ui = ui.clone();
            BoxMakeWriter::new(move || ui.log_writer())
        }
        LogOutput::File(path) => {
            let options = OpenOptions {
                access: Access::Append,
                ..OpenOptions::default()
            };
            BoxMakeWriter::new(Mutex::new(File::open_with(path, &options)?))
        }
    };
    let levels = Targets::new()
        .with_default(Level::DEBUG)
        .with_target(env!("CARGO_CRATE_NAME"), Level::TRACE);
    let lines = layer()
        .with_ansi(false)
        .with_thread_ids(true)
        .with_line_number(true)
        .with_writer(writer);
    registry().with(levels).with(lines).init();
    Ok(())
}
