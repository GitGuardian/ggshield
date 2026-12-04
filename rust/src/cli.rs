use std::io;
use std::path::PathBuf;

use clap::{ArgAction, ArgMatches, Args, CommandFactory, Parser};
use gg_url::DashboardUrl;

use crate::config::{Config, Sources};
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy};
use crate::services::Services;
use crate::subcommands::api_status::{self, ApiStatusArgs};

/// ggshield's command-line interface.
#[derive(Debug, Parser)]
#[command(
    name = "ggshield",
    version = env!("GGSHIELD_VERSION"),
    args_override_self = true
)]
pub struct GGShield {
    #[command(flatten)]
    pub global_options: GlobalOptions,

    #[command(subcommand)]
    pub command: Subcommand,
}

/// Subcommands of the ggshield CLI
///
/// A native command disables clap's help flag and flattens `HelpFlag`: its `--help`
/// then parses, and Rust prints its help. clap's own help flag fails the parse,
/// which hands `ggshield --help` to Python, which knows every command.
#[derive(Debug, clap::Subcommand)]
pub enum Subcommand {
    /// Show API status and version, along with API key and instance sources.
    #[command(disable_help_flag = true)]
    ApiStatus(ApiStatusArgs),
}

/// The `-h, --help` option of a native command.
#[derive(Debug, Args)]
pub struct HelpFlag {
    /// Show this message and exit.
    #[arg(short, long)]
    pub help: bool,
}

impl Subcommand {
    /// Returns whether the command line asks for the help of the command.
    pub fn asks_for_help(&self) -> bool {
        match self {
            Self::ApiStatus(args) => args.help.help,
        }
    }

    /// Returns how the configuration changes the exit code of the
    /// command.
    pub fn exit_code_policy(&self, _sources: &Sources) -> ExitCodePolicy {
        match self {
            Self::ApiStatus(_) => ExitCodePolicy::default(),
        }
    }

    pub fn run(
        self,
        services: &Services,
        _sources: &Sources,
        config: Config,
    ) -> Result<ExitCode, Error> {
        match self {
            Self::ApiStatus(args) => api_status::run(services, &config, &args),
        }
    }
}

/// Prints on stdout the help of the command that `matches` runs.
pub fn print_help(matches: &ArgMatches) -> io::Result<()> {
    let mut command = GGShield::command();
    // Adds the global options to the subcommands, as parsing does.
    command.build();
    let mut level_matches = matches;
    while let Some((name, sub_matches)) = level_matches.subcommand() {
        let Some(subcommand) = command.find_subcommand(name) else {
            break;
        };
        command = subcommand.clone();
        level_matches = sub_matches;
    }
    command.print_help()
}

#[derive(Debug, Args)]
pub struct GlobalOptions {
    /// Set a custom config file. Ignores local and global config files.
    #[arg(long, short, value_name = "FILE")]
    pub config_path: Option<PathBuf>,
    /// URL of the instance to use.
    #[arg(long, global = true, value_name = "URL")]
    pub instance: Option<DashboardUrl>,
    /// Verbose display mode.
    #[arg(long, short, global = true, action = ArgAction::Count)]
    pub verbose: u8,
    /// Send log output to stderr. Equivalent to `--log-file -`.
    #[arg(long, global = true)]
    pub debug: bool,
    /// Send log output to FILE. Use '-' to redirect to stderr.
    #[arg(long, global = true, value_name = "FILE")]
    pub log_file: Option<PathBuf>,
    /// Skip all certificate verification checks. WARNING: this option makes the transfer insecure.
    #[arg(long, global = true)]
    pub insecure: bool,
    /// Deprecated: use --insecure.
    #[arg(long, global = true)]
    pub allow_self_signed: bool,
    /// After executing commands, check if a new version of ggshield is available.
    #[arg(long, global = true, conflicts_with = "no_check_for_updates")]
    pub check_for_updates: bool,
    /// After executing commands, do not check if a new version of ggshield is available.
    #[arg(long, global = true, conflicts_with = "check_for_updates")]
    pub no_check_for_updates: bool,
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;
    use yare::parameterized;

    use super::*;

    /// GIVEN a help request after a native command
    /// WHEN the command line is parsed
    /// THEN it parses, and the command asks for its help, which Rust prints.
    #[parameterized(
        long = { &["ggshield", "api-status", "--help"] },
        short = { &["ggshield", "api-status", "-h"] },
        with_options = { &["ggshield", "api-status", "--json", "--help"] },
    )]
    fn the_help_of_a_native_command_parses(arguments: &[&str]) {
        let cli = GGShield::try_parse_from(arguments).expect("arguments");

        assert!(cli.command.asks_for_help());
    }

    /// GIVEN a help request for ggshield itself
    /// WHEN the command line is parsed
    /// THEN clap shows its help, which hands the request to Python: only Python
    /// knows every command.
    #[parameterized(
        alone = { &["ggshield", "--help"] },
        before_a_native_command = { &["ggshield", "--help", "api-status"] },
    )]
    fn the_help_of_ggshield_does_not_parse(arguments: &[&str]) {
        let error = GGShield::try_parse_from(arguments).expect_err("help");

        assert_eq!(error.kind(), ErrorKind::DisplayHelp);
    }
}
