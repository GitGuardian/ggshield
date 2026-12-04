use std::ffi::OsString;
use std::path::PathBuf;

use clap::{ArgAction, Args, CommandFactory, Parser};
use gg_url::DashboardUrl;
use uuid::Uuid;

use crate::config::{Config, Sources};
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy};
use crate::services::Services;
use crate::subcommands::api_status::{self, ApiStatusArgs};
use crate::subcommands::secret::scan::docset;
use crate::subcommands::secret::scan::{SecretScanCommand, SecretScanSubcommand};
use crate::subcommands::secret::{SecretCommand, SecretSubcommand};

/// ggshield's command-line interface.
#[derive(Debug, Parser)]
#[command(
    version = env!("GGSHIELD_VERSION"),
    args_override_self = true,
    disable_help_subcommand = true
)]
pub struct GGShield {
    #[command(flatten)]
    pub global_options: GlobalOptions,

    #[command(subcommand)]
    pub command: Subcommand,
}

/// A run of a command.
#[derive(Debug, Clone)]
pub struct CommandInfo {
    /// Identifies the run. The API requests and the JSON report of the command
    /// carry it.
    pub id: Uuid,
    /// The command without its options and arguments, for example
    /// `ggshield secret scan docset`.
    pub path: String,
}

impl CommandInfo {
    /// Returns a new run of the command that the command line of `sources` selects.
    pub fn new(sources: &Sources) -> Self {
        Self {
            id: Uuid::new_v4(),
            path: sources.command_path(),
        }
    }
}

/// Subcommands of the ggshield CLI
///
/// clap prints the help of a native command. The help of `ggshield` itself comes
/// from Python, which knows every command: see `is_native_help`.
#[derive(Debug, clap::Subcommand)]
pub enum Subcommand {
    /// Show API status and version, along with API key and instance sources.
    ApiStatus(ApiStatusArgs),
    Secret(SecretCommand),
}

/// Returns whether a help request on the command line `args` (program name
/// first) is for a native command. Otherwise it is for `ggshield` itself, which
/// clap would show with the native commands only.
pub fn is_native_help<I, T>(args: I) -> bool
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    GGShield::command()
        .disable_help_flag(true)
        .ignore_errors(true)
        .try_get_matches_from(args)
        .is_ok_and(|matches| matches.subcommand_name().is_some())
}

impl Subcommand {
    /// Returns how the configuration changes the exit code of the
    /// command.
    pub fn exit_code_policy(&self, sources: &Sources) -> ExitCodePolicy {
        match self {
            Self::ApiStatus(_) => ExitCodePolicy::default(),
            Subcommand::Secret(SecretCommand {
                command: SecretSubcommand::Scan(_),
            }) => ExitCodePolicy::new(sources),
        }
    }

    pub fn run(
        self,
        services: &Services,
        sources: &Sources,
        config: Config,
    ) -> Result<ExitCode, Error> {
        let command_info = CommandInfo::new(sources);
        match self {
            Self::ApiStatus(args) => api_status::run(services, &config, &args, command_info),
            Subcommand::Secret(SecretCommand {
                command:
                    SecretSubcommand::Scan(SecretScanCommand {
                        args: scan_args,
                        command: SecretScanSubcommand::Docset(args),
                    }),
            }) => docset::run(args, scan_args, sources, config, services, command_info),
        }
    }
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
    /// THEN clap shows the help of the command.
    #[parameterized(
        long = { &["ggshield", "api-status", "--help"] },
        short = { &["ggshield", "api-status", "-h"] },
        with_options = { &["ggshield", "api-status", "--json", "--help"] },
        after_a_global_option = { &["ggshield", "--config-path", "x", "api-status", "-h"] },
    )]
    fn the_help_of_a_native_command_is_shown(arguments: &[&str]) {
        let error = GGShield::try_parse_from(arguments).expect_err("help");

        assert_eq!(error.kind(), ErrorKind::DisplayHelp);
        assert!(is_native_help(arguments));
    }

    /// GIVEN a help request for ggshield itself
    /// WHEN it is checked
    /// THEN it is not for a native command, so it goes to Python: only Python
    /// knows every command.
    #[parameterized(
        long = { &["ggshield", "--help"] },
        short = { &["ggshield", "-h"] },
        before_a_native_command = { &["ggshield", "--help", "api-status"] },
    )]
    fn the_help_of_ggshield_is_not_native(arguments: &[&str]) {
        assert!(!is_native_help(arguments));
    }

    /// GIVEN the help subcommand
    /// WHEN the command line is parsed
    /// THEN it fails, so it goes to Python.
    #[parameterized(
        alone = { &["ggshield", "help"] },
        for_a_native_command = { &["ggshield", "help", "api-status"] },
    )]
    fn the_help_subcommand_does_not_parse(arguments: &[&str]) {
        let error = GGShield::try_parse_from(arguments).expect_err("help");

        assert_ne!(error.kind(), ErrorKind::DisplayHelp);
    }
}
