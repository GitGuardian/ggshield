//! `ggshield`: `secret scan ai-hook` and `api-status` in Rust, everything else in Python.
//!
//! This is the `ggshield` the standalone bundle puts on the PATH, so a bug in
//! `dispatch` breaks every ggshield command, not just the hook. See
//! `doc/dev/os-packages.md`.

mod auth_check_cache;
mod cli;
mod config;
mod dispatch;
mod error;
mod exit_code;
mod output;
mod scan_pipeline;
mod services;
mod subcommands;
mod telemetry;
mod tls;
mod ui;
mod utils;

use std::env::args_os;
use std::ffi::OsString;
use std::process::exit;
use std::sync::Mutex;

use clap::error::ErrorKind;
use clap::{ArgMatches, CommandFactory, FromArgMatches};
use gg_fs::{Access, File, OpenOptions};
use tracing::{Level, debug};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::layer;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry;
use tracing_subscriber::util::SubscriberInitExt;

use crate::cli::GGShield;
use crate::config::{Config, LogOutput, Sources};
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy};
use crate::services::Services;
use crate::subcommands::secret::scan::ai_hook;
use crate::ui::Ui;

fn main() {
    // Dispatch before touching stdin: `exec()` hands the untouched descriptor to
    // Python, and reading a byte here would eat the delegated command's input.
    let args: Vec<OsString> = args_os().skip(1).collect();
    if dispatch::is_native_hook(&args) {
        exit(ai_hook::run_native_hook());
    }
    if dispatch::is_warm_notifier(&args) {
        exit(ai_hook::warm_notifier());
    }
    let matches = match GGShield::command().try_get_matches_from(args_os()) {
        Ok(matches) => matches,
        Err(error) if error.kind() == ErrorKind::DisplayHelp && cli::is_native_help(args_os()) => {
            error.exit()
        }
        Err(_) => dispatch::delegate(&args),
    };
    let code = match run(matches) {
        Ok(code) => code,
        Err(error) => {
            ui::print_error(&error);
            ExitCodePolicy::default().apply_to(&Err(error))
        }
    };
    exit(code.into());
}

fn run(matches: ArgMatches) -> Result<ExitCode, Error> {
    let cli = GGShield::from_arg_matches(&matches)?;
    let sources = Sources::load(matches)?.check_versions()?;
    let exit_code_policy = cli.command.exit_code_policy(&sources);
    let (config, warnings) = Config::load(&sources)?;
    let ui = Ui::new(*config.verbosity.value());
    for warning in warnings {
        ui.warning(warning);
    }
    if let Some(output) = config.log_output.value() {
        write_log_lines(output, &ui)?;
    }
    debug!(
        arguments = ?args_os().collect::<Vec<_>>(),
        version = env!("GGSHIELD_VERSION"),
        "ggshield started"
    );
    debug!(?config);
    let services = Services::new(&config, ui)?;
    let result = cli.command.run(&services, &sources, config);
    if let Err(error) = &result {
        if error.is_unauthorized() {
            services.invalidate_auth_check();
        }
        ui::print_error(error);
    }
    Ok(exit_code_policy.apply_to(&result))
}

/// Starts writing the log lines of the process to `output`. Lines for stderr are
/// printed through `ui`. Lines for a file are added at its end.
///
/// This crate logs at all levels. Dependencies log up to the debug level, because
/// at the trace level the HTTP client logs whole requests, with the token and the
/// scanned content.
fn write_log_lines(output: &LogOutput, ui: &Ui) -> Result<(), Error> {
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
