//! `ggshield config`: the commands that manage the configuration.

pub mod set;

use clap::{ArgMatches, Args};

use crate::config::Sources;
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::subcommands::build_config_and_services;
use crate::subcommands::config::set::SetArgs;

/// The keys of the config files that the config commands ignore. `config set` must
/// be able to replace an `instance` that the other commands refuse.
const IGNORED_KEYS: [&str; 1] = ["instance"];

/// The arguments of `ggshield config`. A subcommand is required: `ggshield config`
/// and the subcommands that only Python has fail the parse and go to Python, as does
/// `ggshield config --help`.
#[derive(Debug, Args)]
pub struct ConfigCommand {
    #[command(subcommand)]
    pub command: ConfigSubcommand,
}

/// The subcommands of `ggshield config` that run in Rust.
#[derive(Debug, clap::Subcommand)]
pub enum ConfigSubcommand {
    /// Update the value of the given configuration key.
    ///
    /// Supported keys:
    /// - `default_token_lifetime`
    /// - `instance`
    Set(SetArgs),
}

/// Runs a `ggshield config` command and applies the default exit code policy.
pub fn run(command: ConfigCommand, matches: ArgMatches) -> Result<ExitCode, Failure> {
    let sources = match Sources::load(matches) {
        Ok(sources) => sources,
        Err(error) => return ExitCodePolicy::default().apply(Err(error)),
    };
    ExitCodePolicy::default().apply(run_command(command, sources))
}

/// Runs a `ggshield config` command without the `instance` of the config files.
fn run_command(command: ConfigCommand, sources: Sources) -> Result<ExitCode, Error> {
    let sources = sources
        .without_local_keys(&IGNORED_KEYS)
        .without_global_keys(&IGNORED_KEYS);
    let (_config, services) = build_config_and_services(&sources)?;
    match command.command {
        ConfigSubcommand::Set(args) => set::run(&args, &sources, &services),
    }
}
