use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::str::FromStr;
use std::thread::available_parallelism;

use clap::Args;
use gg_url::DashboardUrl;
use uuid::Uuid;

use crate::config::ConfigParameterValue::CommandArg;
use crate::config::{Boolish, Config, Setting, Sources};
use crate::error::Error;
use crate::exit_code::ExitCodePolicy;
use crate::scan_pipeline::{
    AiHookFailurePolicy, DEFAULT_IGNORED_PATHS, IgnoredMatch, OutputFormat, SecretScanConfig,
};
use crate::ui::Ui;

/// The `--fail-on-server-error` option of the git hook and CI scan commands.
#[derive(Debug, Default, Args)]
pub struct FailOnServerErrorArgs {
    /// Whether git hook and CI scan commands should fail when the GitGuardian server
    /// is unreachable or does not scan the content (rate limit, 5xx response, or a
    /// refusal from a proxy, gateway or firewall). When disabled, the command exits
    /// with code 0 and a warning is displayed instead of blocking the git operation.
    /// Defaults to enabled. Can also be set with the
    /// `GITGUARDIAN_FAIL_ON_SERVER_ERROR` environment variable.
    #[arg(long, overrides_with = "no_fail_on_server_error")]
    fail_on_server_error: bool,
    #[arg(long, overrides_with = "fail_on_server_error", hide = true)]
    no_fail_on_server_error: bool,
}

impl FailOnServerErrorArgs {
    /// Returns the exit code policy of scans, with `fail_on_server_error` from the
    /// options, `GITGUARDIAN_FAIL_ON_SERVER_ERROR` or `secret.fail_on_server_error`.
    pub fn exit_code_policy(&self, sources: &Sources) -> Result<ExitCodePolicy, Error> {
        Ok(ExitCodePolicy {
            fail_on_server_error: self.fail_on_server_error(sources)?,
            ..ExitCodePolicy::new(sources)?
        })
    }

    /// Whether an unavailable server fails the command. Fails if
    /// `GITGUARDIAN_FAIL_ON_SERVER_ERROR` is not a `Boolish`.
    fn fail_on_server_error(&self, sources: &Sources) -> Result<bool, Error> {
        if self.fail_on_server_error {
            return Ok(true);
        }
        if self.no_fail_on_server_error {
            return Ok(false);
        }
        let fail_on_server_error = sources
            .setting(
                Setting::new()
                    .variable("GITGUARDIAN_FAIL_ON_SERVER_ERROR")
                    .ignore_empty_variable()
                    .key("secret.fail_on_server_error")
                    .default_value(Boolish(true)),
            )
            .map_err(|error| error.context("option --fail-on-server-error"))?;
        Ok(fail_on_server_error.value().0)
    }
}

/// The number of commits that a hook scans at most when no setting gives it.
const DEFAULT_MAX_COMMITS_FOR_HOOK: i64 = 50;

/// The number of files of a commit that one git command reads at most when no
/// setting gives it.
const DEFAULT_MAX_DOCS_PER_COMMIT: usize = 20;

/// The settings of the hooks that scan a list of commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitHookConfig {
    /// The number of the newest commits that the hook scans at most.
    pub max_commits: i64,
    /// The number of files of a commit that one git command reads at most.
    pub max_docs_per_commit: usize,
}

impl CommitHookConfig {
    /// Reads the settings. `max_commits` is `GITGUARDIAN_MAX_COMMITS_FOR_HOOK` if
    /// it is an integer other than 0, else the config key `max_commits_for_hook`,
    /// else 50. The group reports an invalid variable. `max_docs_per_commit` is
    /// `GG_MAX_DOCS_PER_COMMIT`, or 20.
    pub fn new(sources: &Sources) -> Result<Self, Error> {
        Ok(Self {
            max_commits: Self::max_commits(sources)?,
            max_docs_per_commit: max_docs_per_commit(sources)?,
        })
    }

    fn max_commits(sources: &Sources) -> Result<i64, Error> {
        let variable = sources
            .setting::<String, _>(Setting::new().variable("GITGUARDIAN_MAX_COMMITS_FOR_HOOK"))?;
        if let Some(max_commits) = variable
            .value()
            .and_then(|text| text.parse::<i64>().ok())
            .filter(|max_commits| *max_commits != 0)
        {
            return Ok(max_commits);
        }
        let key = sources.setting(
            Setting::new()
                .key("max_commits_for_hook")
                .default_value(DEFAULT_MAX_COMMITS_FOR_HOOK),
        )?;
        Ok(*key.value())
    }

    /// Returns the newest `max_commits` of `commits`, which are oldest first. If
    /// there are more, prints that only the newest are scanned.
    pub fn newest_commits(&self, mut commits: Vec<String>, ui: &Ui) -> Vec<String> {
        let count = commits.len();
        if i64::try_from(count).map_or(true, |count| count > self.max_commits) {
            ui.info(format_args!(
                "Too many commits. Scanning last {} commits\n",
                self.max_commits
            ));
            commits.drain(..oldest_dropped(count, self.max_commits));
        }
        commits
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

/// Returns the number of files of a commit that one git command reads at most:
/// `GG_MAX_DOCS_PER_COMMIT`, or 20.
pub fn max_docs_per_commit(sources: &Sources) -> Result<usize, Error> {
    let max_docs = sources.setting(
        Setting::new()
            .variable("GG_MAX_DOCS_PER_COMMIT")
            .default_value(DEFAULT_MAX_DOCS_PER_COMMIT),
    )?;
    Ok(*max_docs.value())
}

#[derive(Debug, Default, Args)]
pub struct SecretScanArgs {
    /// Shorthand for `--format json`.
    #[arg(long, overrides_with = "format", global = true)]
    pub json: bool,
    /// Format to use for the output.
    #[arg(long, value_enum, overrides_with = "json", global = true)]
    pub format: Option<OutputFormat>,
    /// Redirect ggshield output to PATH.
    #[arg(long, short, value_name = "PATH", global = true)]
    pub output: Option<PathBuf>,
    /// Show secrets in plaintext instead of hiding them.
    #[arg(long, global = true)]
    pub show_secrets: bool,
    /// Do not scan paths that match the specified glob-like patterns.
    #[arg(long, value_name = "PATTERNS", global = true)]
    pub exclude: Vec<String>,
    /// Ignore secrets already known by GitGuardian dashboard.
    #[arg(long, global = true)]
    pub ignore_known_secrets: bool,
    /// Exclude results from a detector.
    #[arg(long, short = 'b', value_name = "DETECTOR", global = true)]
    pub banlist_detector: Vec<String>,
    /// Display full details about the dashboard incident if one is found (JSON and SARIF formats only). Requires the 'incidents:read' scope.
    #[arg(long, global = true)]
    pub with_incident_details: bool,
    /// Do not ignore any secret. Possible ignore-reason is shown as well.
    #[arg(long, global = true)]
    pub all_secrets: bool,
    /// Send only the file name (not the full path) to GitGuardian, so incidents record just the filename.
    #[arg(long, global = true)]
    pub filename_only: bool,
    /// Identifier of the custom source in GitGuardian. If used, incidents will be created and visible on the dashboard. Requires the 'scan:create-incidents' scope.
    #[arg(long, global = true)]
    pub source_uuid: Option<String>,
    /// URL of the instance to use.
    #[arg(long, value_name = "URL", global = true)]
    pub instance: Option<DashboardUrl>,
    /// Return a 0 (non-error) status code, even if incidents are found. An error status code will still be returned for other errors, such as connection errors. This option can also be set with the `GITGUARDIAN_EXIT_ZERO` environment variable.
    #[arg(long, global = true)]
    pub exit_zero: bool,
}

/// The largest number of requests sent in parallel when no setting changes it.
const DEFAULT_MAXIMUM_WORKERS: NonZeroUsize = NonZeroUsize::new(32).expect("32 is not zero");

impl SecretScanArgs {
    /// Returns the secret scan config of these arguments and of the settings in
    /// `sources`, with `global` as its global config.
    pub fn into_config(self, sources: &Sources, global: Config) -> Result<SecretScanConfig, Error> {
        let flag = |option: &'static str, key: &'static str| {
            let setting = Setting::new().option(option).key(key).default_value(false);
            *sources.flag(setting).value()
        };

        let mut ignored_detectors = sources.list::<String>("secret.ignored_detectors")?;
        ignored_detectors.push(CommandArg(self.banlist_detector));
        let mut ignored_paths = sources.list::<String>("secret.ignored_paths")?;
        ignored_paths.push(CommandArg(self.exclude));
        let ignored_matches = sources.list::<IgnoredMatch>("secret.ignored_matches")?;

        let prereceive_remediation_message = sources
            .setting::<String, _>(Setting::new().key("secret.prereceive_remediation_message"))?;
        let source_uuid = sources.setting::<SourceUuid, _>(
            Setting::new()
                .option("source_uuid")
                .key("secret.source_uuid"),
        )?;
        let fail_on_server_error = sources.flag(
            Setting::new()
                .key("secret.fail_on_server_error")
                .default_value(true),
        );
        let ai_hook_failure_policy = sources.setting(
            Setting::new()
                .key("secret.ai_hook_failure_policy")
                .default_value(AiHookFailurePolicy::default()),
        )?;
        let maximum_document_size = sources.setting(Setting::new().variable("GG_MAX_DOC_SIZE"))?;
        let maximum_documents_per_scan = sources.setting(Setting::new().variable("GG_MAX_DOCS"))?;
        let maximum_workers = sources.setting(
            Setting::new()
                .variable("GG_MAX_WORKERS")
                .default_value(DEFAULT_MAXIMUM_WORKERS),
        )?;
        let cpu_count = available_parallelism().unwrap_or(NonZeroUsize::MIN);

        let output_format = if self.json {
            OutputFormat::Json
        } else {
            self.format.unwrap_or_default()
        };

        Ok(SecretScanConfig {
            global,
            output_format,
            output: self.output,
            show_secrets: flag("show_secrets", "secret.show_secrets"),
            ignored_detectors: ignored_detectors.all().flatten().cloned().collect(),
            ignored_matches: ignored_matches.all().flatten().cloned().collect(),
            ignored_paths: ignored_paths
                .all()
                .flatten()
                .cloned()
                .chain(DEFAULT_IGNORED_PATHS.map(str::to_string))
                .collect(),
            ignore_known_secrets: flag("ignore_known_secrets", "secret.ignore_known_secrets"),
            with_incident_details: flag("with_incident_details", "secret.with_incident_details"),
            all_secrets: flag("all_secrets", "secret.all_secrets"),
            prereceive_remediation_message: prereceive_remediation_message
                .value()
                .cloned()
                .unwrap_or_default(),
            source_uuid: source_uuid.value().map(|uuid| uuid.0),
            filename_only: flag("filename_only", "secret.filename_only"),
            fail_on_server_error: *fail_on_server_error.value(),
            ai_hook_failure_policy: *ai_hook_failure_policy.value(),
            maximum_document_size: maximum_document_size.value().copied(),
            maximum_documents_per_scan: maximum_documents_per_scan.value().copied(),
            maximum_workers: (*maximum_workers.value()).min(cpu_count),
        })
    }
}

/// The UUID of a custom source.
#[derive(Debug, Clone, Copy)]
struct SourceUuid(Uuid);

impl FromStr for SourceUuid {
    type Err = InvalidSourceUuid;

    fn from_str(text: &str) -> Result<Self, InvalidSourceUuid> {
        Uuid::parse_str(text)
            .map(Self)
            .map_err(|_| InvalidSourceUuid)
    }
}

/// A source UUID that is not a UUID.
#[derive(Debug, thiserror::Error)]
#[error("source-uuid must be a valid UUID")]
struct InvalidSourceUuid;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use yare::parameterized;

    use super::*;
    use crate::utils::test_utils::secret_config;

    /// GIVEN ignore lists in the config file and on the command line
    /// WHEN the secret config is built
    /// THEN each list holds the values of both, and the ignored paths also hold the
    /// default patterns.
    #[test]
    fn ignore_lists_merge_the_file_and_the_command_line() {
        let config = secret_config(
            "version: 2\nsecret:\n  ignored_detectors: [AWS Keys]\n  ignored_paths: [vendor/**]\n  \
             ignored_matches:\n  - name: token\n    match: abcdef\n",
            &["-b", "Generic Password", "--exclude", "dist/**"],
        );

        assert_eq!(
            config.ignored_detectors,
            BTreeSet::from(["AWS Keys".to_string(), "Generic Password".to_string()])
        );
        let expected_paths: BTreeSet<String> = ["dist/**", "vendor/**"]
            .into_iter()
            .chain(DEFAULT_IGNORED_PATHS)
            .map(str::to_string)
            .collect();
        assert_eq!(config.ignored_paths, expected_paths);
        assert_eq!(
            config.ignored_matches,
            [IgnoredMatch {
                name: Some("token".to_string()),
                value: "abcdef".to_string(),
            }]
        );
    }

    /// GIVEN no setting for the number of workers
    /// WHEN the secret config is built
    /// THEN the number of workers is at most the number of CPUs.
    #[test]
    fn the_workers_do_not_exceed_the_cpus() {
        let config = secret_config("version: 2\n", &[]);

        let cpu_count = available_parallelism().expect("CPU count");
        assert!(config.maximum_workers <= cpu_count);
    }

    /// GIVEN a flag set to false in the config file and given on the command line
    /// WHEN the secret config is built
    /// THEN the command line wins, and flags only in the file keep their value.
    #[test]
    fn a_command_line_flag_overrides_the_file() {
        let config = secret_config(
            "version: 2\nsecret:\n  show_secrets: false\n  ignore_known_secrets: true\n",
            &["--show-secrets"],
        );

        assert!(config.show_secrets);
        assert!(config.ignore_known_secrets);
        assert!(!config.all_secrets);
    }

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
