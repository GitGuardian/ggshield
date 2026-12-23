pub mod ai_hook;
pub mod ci;
pub mod commit_range;
pub mod commits;
pub mod config;
pub mod docker;
mod docker_cli;
mod docker_image;
pub mod docset;
mod layer_cache;
pub mod path;
pub mod pre_commit;
pub mod pre_push;
pub mod pre_receive;
pub mod repo;
mod repository_metadata;
mod wildcards;

use clap::{ArgMatches, Args, Subcommand};

use crate::cli::CommandInfo;
use crate::config::{Setting, Sources};
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::subcommands::build_config_and_services;
use crate::subcommands::secret::scan::ci::SecretScanCiArgs;
use crate::subcommands::secret::scan::commit_range::SecretScanCommitRangeArgs;
use crate::subcommands::secret::scan::config::SecretScanArgs;
use crate::subcommands::secret::scan::docker::SecretScanDockerArgs;
use crate::subcommands::secret::scan::docset::SecretScanDocsetArgs;
use crate::subcommands::secret::scan::path::SecretScanPathArgs;
use crate::subcommands::secret::scan::pre_commit::SecretScanPreCommitArgs;
use crate::subcommands::secret::scan::pre_push::SecretScanPrePushArgs;
use crate::subcommands::secret::scan::pre_receive::SecretScanPreReceiveArgs;
use crate::subcommands::secret::scan::repo::SecretScanRepoArgs;
use crate::ui::Ui;

/// The hooks of the pre-commit framework that the `SKIP` variable can name to skip
/// ggshield.
const SKIPPED_HOOK_NAMES: [&str; 2] = ["ggshield", "ggshield-push"];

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
    Ci(SecretScanCiArgs),
    CommitRange(SecretScanCommitRangeArgs),
    Docker(SecretScanDockerArgs),
    /// Scan docset JSONL files.
    ///
    /// The JSONL files must be formatted using the ["Docset" format][1].
    ///
    /// [1]: https://docs.gitguardian.com/ggshield-docs/integrations/other-data-sources/other-data-sources
    Docset(SecretScanDocsetArgs),
    Path(SecretScanPathArgs),
    PreCommit(SecretScanPreCommitArgs),
    PrePush(SecretScanPrePushArgs),
    PreReceive(SecretScanPreReceiveArgs),
    Repo(SecretScanRepoArgs),
}

/// Runs a secret scan command and applies the exit code policy of the command to
/// its result. An error while loading the sources gets the default policy.
pub fn run(
    command: SecretScanCommand,
    matches: ArgMatches,
    command_info: CommandInfo,
) -> Result<ExitCode, Failure> {
    let sources = match Sources::load(matches) {
        Ok(sources) => sources,
        Err(error) => return ExitCodePolicy::default().apply(Err(error)),
    };
    let policy = match &command.command {
        SecretScanSubcommand::Ci(args) => args.fail_on_server_error.exit_code_policy(&sources),
        SecretScanSubcommand::CommitRange(_)
        | SecretScanSubcommand::Docker(_)
        | SecretScanSubcommand::Docset(_)
        | SecretScanSubcommand::Path(_)
        | SecretScanSubcommand::Repo(_) => ExitCodePolicy::new(&sources),
        SecretScanSubcommand::PreCommit(args) => {
            args.fail_on_server_error.exit_code_policy(&sources)
        }
        SecretScanSubcommand::PrePush(args) => args.fail_on_server_error.exit_code_policy(&sources),
        SecretScanSubcommand::PreReceive(args) => {
            args.fail_on_server_error.exit_code_policy(&sources)
        }
    };
    let policy = match policy {
        Ok(policy) => policy,
        Err(error) => return ExitCodePolicy::default().apply(Err(error)),
    };
    policy.apply(run_command(
        command,
        &sources,
        command_info,
        policy.fail_on_server_error,
    ))
}

/// Runs a secret scan command with the config and the services of `sources`. Returns
/// [`ExitCode::ScanFoundProblems`] if a secret was found. A token that the API
/// rejected, during the check of the token or during the scan, is not reused by the
/// next run.
fn run_command(
    command: SecretScanCommand,
    sources: &Sources,
    command_info: CommandInfo,
    fail_on_server_error: bool,
) -> Result<ExitCode, Error> {
    let (config, services) = build_config_and_services(sources)?;
    check_max_commits_for_hook(sources, &services.ui)?;
    let SecretScanCommand {
        args: scan_args,
        command,
    } = command;
    let result = match command {
        SecretScanSubcommand::Ci(_) => ci::run(
            scan_args,
            sources,
            config,
            &services,
            command_info,
            fail_on_server_error,
        ),
        SecretScanSubcommand::CommitRange(args) => {
            commit_range::run(args, scan_args, sources, config, &services, command_info)
        }
        SecretScanSubcommand::Docker(args) => {
            docker::run(args, scan_args, sources, config, &services, command_info)
        }
        SecretScanSubcommand::Docset(args) => {
            docset::run(args, scan_args, sources, config, &services, command_info)
        }
        SecretScanSubcommand::Path(args) => {
            path::run(args, scan_args, sources, config, &services, command_info)
        }
        SecretScanSubcommand::PreCommit(args) => pre_commit::run(
            args,
            scan_args,
            sources,
            config,
            &services,
            command_info,
            fail_on_server_error,
        ),
        SecretScanSubcommand::PrePush(args) => pre_push::run(
            args,
            scan_args,
            sources,
            config,
            &services,
            command_info,
            fail_on_server_error,
        ),
        SecretScanSubcommand::PreReceive(args) => pre_receive::run(
            args,
            scan_args,
            sources,
            config,
            &services,
            command_info,
            fail_on_server_error,
        ),
        SecretScanSubcommand::Repo(args) => {
            repo::run(args, scan_args, sources, config, &services, command_info)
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

/// Prints an error if `GITGUARDIAN_MAX_COMMITS_FOR_HOOK` is not an integer. The
/// command goes on. The value is read for this check only.
fn check_max_commits_for_hook(sources: &Sources, ui: &Ui) -> Result<(), Error> {
    let max_commits = sources
        .setting::<String, _>(Setting::new().variable("GITGUARDIAN_MAX_COMMITS_FOR_HOOK"))?;
    if let Some(text) = max_commits.value()
        && text.parse::<i64>().is_err()
    {
        ui.error(format_args!(
            "Unable to parse GITGUARDIAN_MAX_COMMITS_FOR_HOOK: invalid literal for int() with \
             base 10: '{text}'"
        ));
    }
    Ok(())
}

/// Whether the `SKIP` variable of the pre-commit framework names a ggshield hook.
/// It holds hook names separated by commas.
pub fn hook_skip_requested(sources: &Sources) -> Result<bool, Error> {
    let skip = sources.setting::<String, _>(Setting::new().variable("SKIP"))?;
    Ok(skip.value().is_some_and(|names| {
        names
            .split(',')
            .any(|name| SKIPPED_HOOK_NAMES.contains(&name.trim().to_lowercase().as_str()))
    }))
}
