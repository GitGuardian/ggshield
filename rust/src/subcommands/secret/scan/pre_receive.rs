//! `ggshield secret scan pre-receive`: scans the commits that a push brings to a
//! git server, as a pre-receive hook.
use std::panic::resume_unwind;
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::thread::spawn;
use std::time::Duration;

use clap::Args;
use tracing::debug;
use uuid::Uuid;

use crate::cli::CommandInfo;
use crate::config::{Config, Setting, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::ExitCodePolicy;
use crate::git::Git;
use crate::scan_pipeline::{
    ApiScanner, Exclusions, Pipeline, Scanner, SecretScanConfig, Summary,
    gitlab_webui_output_handlers, read_only_output_handlers,
};
use crate::services::{Services, TokenCheck};
use crate::subcommands::git;
use crate::subcommands::secret::scan::commit_range::{
    CommitRange, EMPTY_SHA, commit_list, hook_input_fields, invalid_hook_input,
};
use crate::subcommands::secret::scan::config::{
    CommitHookConfig, FailOnServerErrorArgs, SecretScanArgs,
};
use crate::subcommands::secret::scan::repository_metadata::RepositoryMetadata;
use crate::telemetry::{ScanOptions, Telemetry};
use crate::ui::Ui;

/// The seconds that the hook waits for the scan when `GITGUARDIAN_TIMEOUT` does
/// not set them. GitHub Enterprise Server stops the pre-receive hooks after five
/// seconds.
const DEFAULT_TIMEOUT_SECONDS: f64 = 4.5;

/// The longest wait that `GITGUARDIAN_TIMEOUT` can set, in seconds. Python fails on
/// a longer one.
const MAX_TIMEOUT_SECONDS: f64 = 2_147_483.0;

/// The push option that skips the scan.
const BREAKGLASS_OPTION: &str = "breakglass";

/// What the first line of stdin must hold.
const INPUT_FORMAT: &str = "The first line of stdin must be `<old sha> <new sha> <ref name>`, as git writes it for a \
     pre-receive hook.";

/// Scan as a pre-receive git hook all commits about to enter the remote git
/// repository.
#[derive(Debug, Default, Args)]
pub struct SecretScanPreReceiveArgs {
    #[command(flatten)]
    pub fail_on_server_error: FailOnServerErrorArgs,
    /// The arguments that a git server may pass to the hook. They are not used.
    #[arg(hide = true)]
    prereceive_args: Vec<String>,
}

/// How long the hook waits for the scan.
#[derive(Debug)]
enum ScanTimeout {
    After(Duration),
    /// As long as the scan takes.
    Unlimited,
}

/// A scan of the pushed commits, with everything it needs to run in a thread of
/// its own.
struct CommitScan {
    git: Git,
    exclusions: Exclusions,
    /// The SHAs of the commits, oldest first.
    commits: Vec<String>,
    max_docs_per_commit: usize,
    metadata: RepositoryMetadata,
    token_check: TokenCheck,
    secret_scan_config: SecretScanConfig,
    command_id: Uuid,
    ui: Ui,
    /// Whether the report is the line for the web UI of GitLab.
    gitlab_webui: bool,
}

/// Scans the commits that a push brings to the server, from the first line of
/// stdin, with the settings of `secret_scan_args`. `command` identifies the
/// command in the request headers and the reports. `fail_on_server_error` is the
/// value that the exit code policy of the command uses. At most the newest commits
/// that `CommitHookConfig` allows are scanned. With `GL_PROTOCOL=web`, set by
/// GitLab for a push from its web UI, the report is one line on stderr.
///
/// Nothing is scanned if a push option is `breakglass`, for a deleted branch, or if
/// every pushed commit is already on a branch.
///
/// The check of the token and the scan run for at most `GITGUARDIAN_TIMEOUT`
/// seconds, 4.5 by default. With 0 they have no time limit. When the time is up,
/// the hook says so and accepts the push.
///
/// Returns the summary of the scan, empty if nothing was scanned. If a secret was
/// found, it prints how to remediate it after the report. An error that means that
/// the server is unavailable says that the pushed commits were not scanned.
pub fn run(
    _args: SecretScanPreReceiveArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
    fail_on_server_error: bool,
) -> Result<Summary, Error> {
    let git = git(sources)?;
    let hook_config = CommitHookConfig::new(sources)?;
    let mut secret_scan_config = secret_scan_args.into_config(sources, config)?;
    secret_scan_config.fail_on_server_error = fail_on_server_error;
    let exclusions = Exclusions::new(secret_scan_config.ignored_paths.iter().map(String::as_str))?;
    // Before the breakglass check, so that a push without a token fails, as in
    // Python.
    services.require_token(&secret_scan_config.global)?;
    let gl_protocol = sources.setting::<String, _>(Setting::new().variable("GL_PROTOCOL"))?;
    let gitlab_webui = gl_protocol
        .value()
        .is_some_and(|protocol| protocol == "web");
    let ui = &services.ui;
    if breakglass_requested(sources)? {
        ui.info("SKIP: breakglass detected. Skipping GitGuardian pre-receive hook.");
        return Ok(Summary::default());
    }

    let after = pushed_commit()?;
    debug!(%after, "pushed commit");
    if after == EMPTY_SHA {
        ui.info("Deletion event or nothing to scan.");
        return Ok(Summary::default());
    }
    let repository = git.current_repository()?;
    // The old commit of the line is left out: after a force push, it is not part
    // of the branch any more.
    let Some(start) = repository
        .commits_not_on_branches(&after)?
        .into_iter()
        .next()
    else {
        ui.info("Pushed branch does not contain any new commit.");
        return Ok(Summary::default());
    };
    let max_count = usize::try_from(hook_config.max_commits.saturating_add(1)).ok();
    let commits = commit_list(&repository, &format!("{start}~1...{after}"), max_count)?;
    if commits.is_empty() {
        return Err(Error::from(Cause::Internal)
            .context(format!("git listed no commit from {start}~1 to {after}.")));
    }
    let commits = hook_config.newest_commits(commits, ui);
    ui.verbose(format_args!("Commits to scan: {}", commits.len()));
    let timeout = scan_timeout(sources, ui)?;
    // Python sends no machine host name for this command.
    let metadata = RepositoryMetadata::new("pre_receive", &repository, None, sources)?;

    let telemetry = Telemetry::new(&command, &secret_scan_config.global)
        .with_scan_options(ScanOptions::from(&secret_scan_config));
    let required_scopes = secret_scan_config.required_token_scopes();
    let token_check = services
        .api_client(&secret_scan_config.global, &telemetry)
        .scopes(&required_scopes)
        .single_retry()
        .deferred_check()?;
    let scan = CommitScan {
        git,
        exclusions,
        commits,
        max_docs_per_commit: hook_config.max_docs_per_commit,
        metadata,
        token_check,
        secret_scan_config,
        command_id: command.id,
        ui: ui.clone(),
        gitlab_webui,
    };
    scan_within(timeout, ui, scan).map_err(not_scanned)
}

impl CommitScan {
    /// Checks the token, scans the commits, prints the report, and then how to
    /// remediate a secret if one was found: the message of the config, else the one
    /// of the instance.
    fn run(self) -> Result<Summary, Error> {
        let Self {
            git,
            exclusions,
            commits,
            max_docs_per_commit,
            metadata,
            token_check,
            secret_scan_config,
            command_id,
            ui,
            gitlab_webui,
        } = self;
        let api_client = token_check.run()?;
        let remediation_message = match secret_scan_config.prereceive_remediation_message.as_str() {
            "" => api_client
                .check
                .remediation_messages
                .clone()
                .unwrap_or_default()
                .pre_receive()
                .to_owned(),
            message => message.to_owned(),
        };
        let scanner = Scanner::Api(ApiScanner::new(api_client, &secret_scan_config));
        let repository = git.current_repository()?;
        let input = CommitRange::from_metadata(
            &repository,
            &exclusions,
            commits,
            max_docs_per_commit,
            metadata,
        );
        let pipeline = Pipeline::new(None);
        let summary = if gitlab_webui {
            let output_handlers = gitlab_webui_output_handlers(&secret_scan_config, &input, &ui);
            pipeline.run(&scanner, input, output_handlers)?
        } else {
            let output_handlers =
                read_only_output_handlers(&secret_scan_config, command_id, &input, &ui);
            pipeline.run(&scanner, input, output_handlers)?
        };
        if summary.total_secrets_count > 0 {
            ui.info(remediation_message);
        }
        Ok(summary)
    }
}

/// Runs `scan` in a thread and waits for it as `timeout` says. On timeout, prints
/// that the hook took too long and returns an empty summary. The thread is left
/// running, and the process does not wait for it. Panics if the scan panics.
fn scan_within(timeout: ScanTimeout, ui: &Ui, scan: CommitScan) -> Result<Summary, Error> {
    let (sender, receiver) = sync_channel(1);
    let thread = spawn(move || {
        let _ = sender.send(scan.run());
    });
    let received = match timeout {
        ScanTimeout::After(timeout) => receiver.recv_timeout(timeout),
        ScanTimeout::Unlimited => receiver.recv().map_err(|_| RecvTimeoutError::Disconnected),
    };
    match received {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => {
            ui.error("Pre-receive hook took too long");
            Ok(Summary::default())
        }
        // The thread ended without a result: it panicked.
        Err(RecvTimeoutError::Disconnected) => match thread.join() {
            Err(panic) => resume_unwind(panic),
            Ok(()) => Err(Cause::Internal.into()),
        },
    }
}

/// Whether a push option is `breakglass`. Git passes the number of push options
/// in `GIT_PUSH_OPTION_COUNT` and each option in `GIT_PUSH_OPTION_<n>`. Fails if
/// the count is not an integer.
fn breakglass_requested(sources: &Sources) -> Result<bool, Error> {
    let Some(count) = sources.variable("GIT_PUSH_OPTION_COUNT") else {
        return Ok(false);
    };
    let count = count.trim().parse::<i64>().map_err(|_| {
        invalid_hook_input(format!("invalid literal for int() with base 10: '{count}'"))
            .context("GIT_PUSH_OPTION_COUNT must be the number of push options, as git sets it.")
    })?;
    Ok((0..count).any(|index| {
        sources.variable(&format!("GIT_PUSH_OPTION_{index}")) == Some(BREAKGLASS_OPTION)
    }))
}

/// Returns the new commit of the first line of stdin, which git writes as
/// `<old sha> <new sha> <ref name>`. Fails without input, or if the line has fewer
/// than three fields.
fn pushed_commit() -> Result<String, Error> {
    let Some(mut fields) = hook_input_fields(3, INPUT_FORMAT)? else {
        return Err(
            invalid_hook_input("Invalid input arguments: ''".to_owned()).context(INPUT_FORMAT)
        );
    };
    Ok(fields.swap_remove(1))
}

/// Returns how long the hook waits for the scan: `GITGUARDIAN_TIMEOUT` seconds,
/// 4.5 by default, or as long as the scan takes, for 0. A value that is not a
/// number, a negative one, or one above `MAX_TIMEOUT_SECONDS`, `inf` and `nan`
/// included, prints an error and gives the default.
fn scan_timeout(sources: &Sources, ui: &Ui) -> Result<ScanTimeout, Error> {
    let default = ScanTimeout::After(Duration::from_secs_f64(DEFAULT_TIMEOUT_SECONDS));
    let timeout = sources.setting::<String, _>(Setting::new().variable("GITGUARDIAN_TIMEOUT"))?;
    let Some(text) = timeout.value() else {
        return Ok(default);
    };
    let Ok(seconds) = text.trim().parse::<f64>() else {
        ui.error(format_args!(
            "Unable to parse GITGUARDIAN_TIMEOUT: could not convert string to float: '{text}'"
        ));
        return Ok(default);
    };
    if seconds < 0.0 {
        ui.error(format_args!(
            "Invalid GITGUARDIAN_TIMEOUT: {seconds:?} is negative, using \
             {DEFAULT_TIMEOUT_SECONDS} seconds"
        ));
        return Ok(default);
    }
    if seconds.is_nan() || seconds > MAX_TIMEOUT_SECONDS {
        ui.error(format_args!(
            "Invalid GITGUARDIAN_TIMEOUT: '{}' is not a number of seconds up to \
             {MAX_TIMEOUT_SECONDS}, using {DEFAULT_TIMEOUT_SECONDS} seconds",
            text.trim()
        ));
        return Ok(default);
    }
    if seconds == 0.0 {
        return Ok(ScanTimeout::Unlimited);
    }
    Ok(ScanTimeout::After(Duration::from_secs_f64(seconds)))
}

/// Adds to `error`, if the server is unavailable, that the pushed commits were not
/// scanned.
fn not_scanned(error: Error) -> Error {
    match ExitCodePolicy::is_server_unavailable(&error) {
        true => error.context("GitGuardian did not scan the pushed commits."),
        false => error,
    }
}
