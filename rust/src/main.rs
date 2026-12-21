//! `ggshield`: `secret scan ai-hook`, `api-status`, `auth login` and `honeytoken plant`
//! in Rust, everything else in Python.
//!
//! This is the `ggshield` the standalone bundle puts on the PATH, so a bug in
//! `dispatch` breaks every ggshield command, not just the hook. See
//! `doc/dev/os-packages.md`.

// Parts of `ai_agent` are used by `machine doctor` only, which is built with the
// `machine-doctor` feature only.
#[cfg_attr(not(feature = "machine-doctor"), allow(dead_code, unused_imports))]
mod ai_agent;
mod ai_discovery;
mod cache;
mod cli;
mod config;
mod dispatch;
mod error;
mod exit_code;
mod git;
mod git_hooks;
mod honeytoken;
mod log_output;
mod machine_users;
mod output;
mod scan_pipeline;
mod services;
mod subcommands;
mod telemetry;
mod tls;
mod ui;
mod utils;

use std::env::{args_os, var};
use std::ffi::OsString;
use std::process::exit;

use clap::error::ErrorKind;
use clap::{CommandFactory, FromArgMatches};

use crate::cli::GGShield;
use crate::exit_code::Failure;
use crate::subcommands::secret::scan::ai_hook;

fn main() {
    // Dispatch before touching stdin: `exec()` hands the untouched descriptor to
    // Python, and reading a byte here would eat the delegated command's input.
    let args: Vec<OsString> = args_os().skip(1).collect();
    if var("GGSHIELD_FORCE_PYTHON")
        .is_ok_and(|value| !matches!(value.to_lowercase().as_str(), "" | "0" | "false"))
    {
        dispatch::delegate(&args);
    }
    if dispatch::is_native_hook(&args) {
        exit(ai_hook::run_native_hook());
    }
    if dispatch::is_warm_notifier(&args) {
        exit(ai_hook::warm_notifier());
    }
    if dispatch::is_redact_session(&args) {
        exit(ai_hook::redact_session());
    }
    let matches = match GGShield::command().try_get_matches_from(args_os()) {
        Ok(matches) => matches,
        Err(error) if error.kind() == ErrorKind::DisplayHelp => error.exit(),
        Err(_) => dispatch::delegate(&args),
    };
    let Ok(cli) = GGShield::from_arg_matches(&matches) else {
        dispatch::delegate(&args);
    };
    let code = match cli.command.run(matches) {
        Ok(code) => code,
        Err(Failure { error, code }) => {
            ui::print_error(&error);
            code
        }
    };
    exit(code.into());
}
