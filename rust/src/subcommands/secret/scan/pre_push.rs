//! `ggshield secret scan pre-push`: scans the commits that a push sends, as a
//! pre-push hook.
use std::io::{self, ErrorKind, Read, stdin};

use clap::Args;
use tracing::debug;

use crate::cli::CommandInfo;
use crate::config::{Config, Setting, Sources};
use crate::error::{Cause, Error};
use crate::git::{GitError, Repository};
use crate::scan_pipeline::{ApiScanner, Exclusions, Pipeline, Scanner, Summary, output_handlers};
use crate::services::Services;
use crate::subcommands::git;
use crate::subcommands::secret::scan::commit_range::{
    CommitRange, EMPTY_SHA, EMPTY_TREE, commit_list,
};
use crate::subcommands::secret::scan::config::{
    CommitHookConfig, FailOnServerErrorArgs, SecretScanArgs,
};
use crate::subcommands::secret::scan::hook_skip_requested;
use crate::telemetry::{ScanOptions, Telemetry, machine_hostname};
use crate::ui::Ui;

/// The warning for a hook that does not pass the name and URL of the remote.
const OUTDATED_HOOK_MESSAGE: &str = "The installed pre-push hook did not pass its \
command-line arguments to ggshield. This can cause the hook to fail if the name of the remote \
you are pushing to is not \"origin\".

This can happen if the hook has been created manually or by an old version of ggshield.

To fix it, either edit the hook manually or make a backup of it and reinstall it with the \
following command:

    ggshield install -m local -t pre-push -f
";

/// The remote that a hook without arguments pushes to.
const DEFAULT_REMOTE: &str = "origin";

/// Scan as a pre-push git hook all commits that are about to be pushed.
#[derive(Debug, Default, Args)]
pub struct SecretScanPrePushArgs {
    #[command(flatten)]
    pub fail_on_server_error: FailOnServerErrorArgs,
    /// The arguments that git passes to the hook: the name of the remote and its
    /// URL.
    #[arg(hide = true)]
    prepush_args: Vec<String>,
}

/// The local and remote commits of a push, as the hook received them.
struct PushedRefs {
    local: String,
    remote: String,
    /// The remote pushed to, for refs read from stdin. The remote commit of a new
    /// branch is found from its refs.
    remote_name: Option<String>,
}

/// Scans the commits that a push sends, read from the variables of the pre-commit
/// framework or from the refs on stdin, with the settings of `secret_scan_args`.
/// `command` identifies the command in the request headers and the reports.
/// `fail_on_server_error` is the value that the exit code policy of the command
/// uses. At most the newest commits that `CommitHookConfig` allows are scanned.
///
/// Nothing is scanned if the `SKIP` variable names the hook, for a deleted
/// branch, or if git cannot list the commits.
///
/// Returns the summary of the scan, empty if nothing was scanned. If a secret was
/// found, it prints how to remediate it after the report.
pub fn run(
    args: SecretScanPrePushArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
    fail_on_server_error: bool,
) -> Result<Summary, Error> {
    // Read before `SKIP`, so that an invalid setting fails a skipped hook too.
    let git = git(sources)?;
    let CommitHookConfig {
        max_commits,
        max_docs_per_commit,
    } = CommitHookConfig::new(sources)?;
    let mut secret_scan_config = secret_scan_args.into_config(sources, config)?;
    secret_scan_config.fail_on_server_error = fail_on_server_error;
    let exclusions = Exclusions::new(secret_scan_config.ignored_paths.iter().map(String::as_str))?;
    services.require_token(&secret_scan_config.global)?;
    let ui = &services.ui;
    if hook_skip_requested(sources)? {
        ui.warning("Skipping ggshield hook based on SKIP environment variable.");
        return Ok(Summary::default());
    }

    let pushed = pushed_refs(&args, sources, ui)?;
    debug!(local = %pushed.local, remote = %pushed.remote, "refs");
    if pushed.local == EMPTY_SHA {
        ui.info("Deletion event or nothing to scan.");
        return Ok(Summary::default());
    }
    let repository = match (git.current_repository(), &pushed.remote_name) {
        (Ok(repository), _) => repository,
        // Without a repository, git cannot list the commits of the refs of the
        // pre-commit framework.
        (Err(GitError::NotARepository), None) => {
            let (before, _) = scanned_range(ui, &pushed.remote, &pushed.local, max_commits);
            warn_no_commits(ui, &before, &pushed.local);
            return Ok(Summary::default());
        }
        (Err(error), _) => return Err(error.into()),
    };
    let local = pushed.local;
    let remote = match &pushed.remote_name {
        Some(remote_name) => remote_commit(&repository, &local, pushed.remote, remote_name)?,
        None => pushed.remote,
    };

    let (before, range) = scanned_range(ui, &remote, &local, max_commits);
    let mut commits = commit_list(
        &repository,
        &range,
        usize::try_from(max_commits.saturating_add(1)).ok(),
    )?;
    if commits.is_empty() {
        warn_no_commits(ui, &before, &local);
        return Ok(Summary::default());
    }
    let count = commits.len();
    if i64::try_from(count).map_or(true, |count| count > max_commits) {
        ui.info(format_args!(
            "Too many commits. Scanning last {max_commits} commits\n"
        ));
        commits.drain(..oldest_dropped(count, max_commits));
    }
    ui.verbose(format_args!("Commits to scan: {}", commits.len()));

    let input = CommitRange::new(
        &repository,
        &exclusions,
        commits,
        max_docs_per_commit,
        "pre_push",
        machine_hostname(sources)?,
        sources,
    )?;
    let telemetry = Telemetry::new(&command, &secret_scan_config.global)
        .with_scan_options(ScanOptions::from(&secret_scan_config));
    let required_scopes = secret_scan_config.required_token_scopes();
    let api_client = services
        .api_client(&secret_scan_config.global, &telemetry)
        .scopes(&required_scopes)
        .check()?;
    let remediation_messages = api_client
        .check
        .remediation_messages
        .clone()
        .unwrap_or_default();
    let scanner = Scanner::Api(ApiScanner::new(api_client, &secret_scan_config));
    let output_handlers = output_handlers(&secret_scan_config, command.id, &input, ui);
    let summary = Pipeline::new(None).run(&scanner, input, output_handlers)?;
    if summary.total_secrets_count > 0 {
        ui.info(remediation_messages.pre_push());
    }
    Ok(summary)
}

/// Returns the refs of the push: the variables of the pre-commit framework if it
/// set both of a pair, or else the first line of stdin. A hook without arguments
/// gets a warning and pushes to `origin`.
fn pushed_refs(
    args: &SecretScanPrePushArgs,
    sources: &Sources,
    ui: &Ui,
) -> Result<PushedRefs, Error> {
    for (local, remote) in [
        ("PRE_COMMIT_SOURCE", "PRE_COMMIT_ORIGIN"),
        ("PRE_COMMIT_FROM_REF", "PRE_COMMIT_TO_REF"),
    ] {
        let local = sources.setting::<String, _>(Setting::new().variable(local))?;
        let remote = sources.setting::<String, _>(Setting::new().variable(remote))?;
        if let (Some(local), Some(remote)) = (local.value(), remote.value()) {
            return Ok(PushedRefs {
                local: local.clone(),
                remote: remote.clone(),
                remote_name: None,
            });
        }
    }
    let remote_name = match args.prepush_args.first() {
        Some(remote_name) => remote_name.clone(),
        None => {
            ui.warning(OUTDATED_HOOK_MESSAGE);
            DEFAULT_REMOTE.to_string()
        }
    };
    stdin_refs(remote_name)
}

/// Returns the refs of a push to `remote_name`, with the local and remote commits
/// of the first line of stdin, which git writes as
/// `<local ref> <local sha> <remote ref> <remote sha>`. Without input, there is
/// nothing to push, and both are `EMPTY_SHA`.
fn stdin_refs(remote_name: String) -> Result<PushedRefs, Error> {
    let mut input = String::new();
    stdin()
        .read_to_string(&mut input)
        .map_err(|error| Error::from(Cause::Input(error)))?;
    debug!(%input, "pre-push input");
    let Some(line) = input.trim().lines().next() else {
        return Ok(PushedRefs {
            local: EMPTY_SHA.to_string(),
            remote: EMPTY_SHA.to_string(),
            remote_name: Some(remote_name),
        });
    };
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 4 {
        let message = format!(
            "not enough values to unpack (expected 4, got {})",
            fields.len()
        );
        return Err(Error::from(Cause::Input(io::Error::new(
            ErrorKind::InvalidData,
            message,
        )))
        .context(
            "The first line of stdin must be `<local ref> <local sha> <remote ref> <remote \
                 sha>`, as git writes it for a pre-push hook.",
        ));
    }
    Ok(PushedRefs {
        local: fields[1].to_string(),
        remote: fields[3..].join(" "),
        remote_name: Some(remote_name),
    })
}

/// Returns the remote commit to scan from: `remote` if the remote branch exists,
/// or else the parent of the first commit of `local` that no ref of `remote_name`
/// reaches. `local` itself if every commit of `local` is on the remote.
fn remote_commit(
    repository: &Repository<'_>,
    local: &str,
    remote: String,
    remote_name: &str,
) -> Result<String, Error> {
    if repository.has_reference(&format!("{remote}^{{commit}}"))? {
        return Ok(remote);
    }
    let start = repository
        .commits_not_on_remote(local, remote_name)?
        .into_iter()
        .next();
    Ok(match start {
        Some(start) => format!("{start}~1"),
        None => local.to_string(),
    })
}

/// Returns the first revision of the range to scan and the range, for the
/// commits from `remote` to `local`. For a new tree, `remote` is `EMPTY_SHA`, the
/// range starts at the empty tree, and a message says that at most `max_commits`
/// commits are scanned.
fn scanned_range(ui: &Ui, remote: &str, local: &str, max_commits: i64) -> (String, String) {
    if remote == EMPTY_SHA {
        ui.info(format_args!(
            "New tree event. Scanning last {max_commits} commits."
        ));
        (EMPTY_TREE.to_string(), format!("{EMPTY_TREE} {local}"))
    } else {
        (remote.to_string(), format!("{remote}...{local}"))
    }
}

/// Returns how many of the oldest of `count` commits are not scanned, as the
/// Python slice `commits[-max_commits:]` gives it: all but the newest
/// `max_commits`, none for 0, and `-max_commits` for a negative value.
fn oldest_dropped(count: usize, max_commits: i64) -> usize {
    match usize::try_from(max_commits) {
        Ok(0) => 0,
        Ok(kept) => count.saturating_sub(kept),
        Err(_) => {
            usize::try_from(max_commits.unsigned_abs()).map_or(count, |dropped| dropped.min(count))
        }
    }
}

/// Warns that git listed no commit between `before` and `after`, so the hook
/// scans nothing.
fn warn_no_commits(ui: &Ui, before: &str, after: &str) {
    ui.warning(format_args!(
        "Unable to get commit range.\n  before: {before}\n  after: {after}\nSkipping pre-push hook\n"
    ));
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN more commits than `max_commits_for_hook` allows
    /// WHEN the oldest commits are dropped
    /// THEN the count follows the Python slice `commits[-max_commits:]`.
    #[parameterized(
        newest_kept = { 5, 3, 2 },
        zero_keeps_all = { 1, 0, 0 },
        negative_drops_oldest = { 5, -2, 2 },
        negative_beyond_count = { 1, -3, 1 },
    )]
    fn the_oldest_commits_are_dropped(count: usize, max_commits: i64, expected: usize) {
        assert_eq!(oldest_dropped(count, max_commits), expected);
    }
}
