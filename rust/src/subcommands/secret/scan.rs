pub mod ai_hook;
pub mod config;
pub mod docset;

use clap::{ArgMatches, Args, Subcommand};

use crate::cli::CommandInfo;
use crate::config::Sources;
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::subcommands::build_config_and_services;
use crate::subcommands::secret::scan::config::SecretScanArgs;
use crate::subcommands::secret::scan::docset::SecretScanDocsetArgs;

/// The arguments of `ggshield secret scan`. Its options are also accepted after the
/// scan command, as Python accepts them on both.
#[derive(Debug, Args)]
pub struct SecretScanCommand {
    #[command(flatten)]
    pub args: SecretScanArgs,
    #[command(subcommand)]
    pub command: SecretScanSubcommand,
}

/// The subcommands of `ggshield secret scan`.
#[derive(Debug, Subcommand)]
pub enum SecretScanSubcommand {
    /// Scan docset JSONL files.
    ///
    /// The JSONL files must be formatted using the ["Docset" format][1].
    ///
    /// [1]: https://docs.gitguardian.com/ggshield-docs/integrations/other-data-sources/other-data-sources
    Docset(SecretScanDocsetArgs),
}

/// Runs a secret scan command and applies the exit code policy of scans to its
/// result. An error while loading the sources gets the default policy.
pub fn run(
    command: SecretScanCommand,
    matches: ArgMatches,
    command_info: CommandInfo,
) -> Result<ExitCode, Failure> {
    let sources = match Sources::load(matches) {
        Ok(sources) => sources,
        Err(error) => return ExitCodePolicy::default().apply(Err(error)),
    };
    let policy = match ExitCodePolicy::new(&sources) {
        Ok(policy) => policy,
        Err(error) => return ExitCodePolicy::default().apply(Err(error)),
    };
    policy.apply(run_command(command, &sources, command_info))
}

/// Runs a secret scan command with the config and the services of `sources`. Returns
/// [`ExitCode::ScanFoundProblems`] if a secret was found. A token that the API
/// rejected, during the check of the token or during the scan, is not reused by the
/// next run.
fn run_command(
    command: SecretScanCommand,
    sources: &Sources,
    command_info: CommandInfo,
) -> Result<ExitCode, Error> {
    let (config, services) = build_config_and_services(sources)?;
    let SecretScanCommand {
        args: scan_args,
        command,
    } = command;
    let result = match command {
        SecretScanSubcommand::Docset(args) => {
            docset::run(args, scan_args, sources, config, &services, command_info)
        }
    };
    let rejected = match &result {
        Ok(summary) => summary
            .errors
            .iter()
            .any(|failure| failure.error.is_unauthorized()),
        Err(error) => error.is_unauthorized(),
    };
    if rejected {
        services.invalidate_auth_check();
    }
    let summary = result?;
    for description in summary.reported_failures().into_values() {
        services.ui.error(description);
    }
    if summary.total_secrets_count > 0 {
        Ok(ExitCode::ScanFoundProblems)
    } else {
        Ok(ExitCode::Success)
    }
}
