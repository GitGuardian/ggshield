//! `ggshield secret scan commit-range`: scans the commits of a range.

use clap::Args;

use crate::cli::{CommandInfo, usage_error};
use crate::config::{Config, Sources};
use crate::error::Error;
use crate::git::GitError;
use crate::scan_pipeline::{ApiScanner, Exclusions, Pipeline, Scanner, Summary, output_handlers};
use crate::services::Services;
use crate::subcommands::git;
use crate::subcommands::secret::scan::commits::{CommitRange, commit_list};
use crate::subcommands::secret::scan::config::{SecretScanArgs, max_docs_per_commit};
use crate::telemetry::{ScanOptions, Telemetry};

/// Scan each commit in the given commit range.
///
/// Any git compatible commit range can be provided as an input.
///
/// Example: `ggshield secret scan commit-range HEAD~1...`
#[derive(Debug, Args)]
pub struct SecretScanCommitRangeArgs {
    /// The revisions of the range, separated by spaces.
    commit_range: String,
}

/// Scans each commit of the range of `args` in the repository of the current
/// directory, with the settings of `secret_scan_args`. `command` identifies the
/// command in the request headers and the reports.
///
/// Fails with a usage error outside a git repository, or if the range is unknown
/// or holds no commit. Returns the summary of the scan.
pub fn run(
    args: SecretScanCommitRangeArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
) -> Result<Summary, Error> {
    let git = git(sources)?;
    let max_docs_per_commit = max_docs_per_commit(sources)?;
    let secret_scan_config = secret_scan_args.into_config(sources, config)?;
    let exclusions = Exclusions::new(secret_scan_config.ignored_paths.iter().map(String::as_str))?;
    services.require_token(&secret_scan_config.global)?;
    let ui = &services.ui;
    let repository = match git.current_repository() {
        Ok(repository) => repository,
        Err(GitError::NotARepository) => return Err(invalid_commit_range()),
        Err(error) => return Err(error.into()),
    };
    let commits = commit_list(&repository, &args.commit_range, None)?;
    if commits.is_empty() {
        return Err(invalid_commit_range());
    }
    ui.verbose(format_args!("Commits to scan: {}", commits.len()));

    let input = CommitRange::new(
        &repository,
        &exclusions,
        commits,
        max_docs_per_commit,
        "commit_range",
        None,
        sources,
    )?;
    let telemetry = Telemetry::new(&command, &secret_scan_config.global)
        .with_scan_options(ScanOptions::from(&secret_scan_config));
    let required_scopes = secret_scan_config.required_token_scopes();
    let api_client = services
        .api_client(&secret_scan_config.global, &telemetry)
        .scopes(&required_scopes)
        .check()?;
    let scanner = Scanner::Api(ApiScanner::new(api_client, &secret_scan_config));
    let output_handlers = output_handlers(&secret_scan_config, command.id, &input, ui);
    Pipeline::new(None).run(&scanner, input, output_handlers)
}

/// Returns the usage error for a range without commits, or for a directory
/// outside a git repository.
fn invalid_commit_range() -> Error {
    usage_error(&["secret", "scan", "commit-range"], "invalid commit range")
}
