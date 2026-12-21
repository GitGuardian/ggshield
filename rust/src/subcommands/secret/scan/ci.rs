//! `ggshield secret scan ci`: scans the commits that triggered a CI pipeline.

use clap::Args;
use tracing::warn;

use crate::cli::{CommandInfo, usage_error};
use crate::config::{Config, Setting, Sources};
use crate::error::{Cause, Error};
use crate::git::{GitError, Repository};
use crate::scan_pipeline::{
    ApiScanner, Exclusions, Pipeline, Scanner, Summary, read_only_output_handlers,
};
use crate::services::Services;
use crate::subcommands::git;
use crate::subcommands::secret::scan::commit_range::{CommitRange, EMPTY_SHA, commit_list};
use crate::subcommands::secret::scan::config::{
    FailOnServerErrorArgs, SecretScanArgs, max_docs_per_commit,
};
use crate::telemetry::{ScanOptions, Telemetry};
use crate::ui::Ui;

/// The base commit when the CI gives none.
const DEFAULT_BASE_COMMIT: &str = "HEAD";

/// Scan the set of pushed commits that triggered the CI pipeline.
#[derive(Debug, Args)]
pub struct SecretScanCiArgs {
    #[command(flatten)]
    pub fail_on_server_error: FailOnServerErrorArgs,
}

/// A CI that `secret scan ci` supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SupportedCi {
    Gitlab,
    Travis,
    Circleci,
    Jenkins,
    Github,
    Bitbucket,
    Drone,
    Harness,
    Azure,
}

impl SupportedCi {
    /// The supported CIs, in the order of the error message.
    const ALL: [Self; 9] = [
        Self::Gitlab,
        Self::Travis,
        Self::Circleci,
        Self::Jenkins,
        Self::Github,
        Self::Bitbucket,
        Self::Drone,
        Self::Harness,
        Self::Azure,
    ];

    /// The variables that show that a CI runs the command, in the order they are
    /// checked. Harness also sets `DRONE`, so it is checked first.
    const DETECTION_VARIABLES: [(&'static str, Self); 10] = [
        ("GITLAB_CI", Self::Gitlab),
        ("GITHUB_ACTIONS", Self::Github),
        ("TRAVIS", Self::Travis),
        ("JENKINS_HOME", Self::Jenkins),
        ("JENKINS_URL", Self::Jenkins),
        ("CIRCLECI", Self::Circleci),
        ("BITBUCKET_COMMIT", Self::Bitbucket),
        ("HARNESS_BUILD_ID", Self::Harness),
        ("DRONE", Self::Drone),
        ("BUILD_BUILDID", Self::Azure),
    ];

    /// Returns the CI that runs the command: the first whose variable is set and
    /// not empty. Fails with a usage error outside a supported CI.
    fn from_ci_env(sources: &Sources) -> Result<Self, Error> {
        for (variable, ci) in Self::DETECTION_VARIABLES {
            let value = sources
                .setting::<String, _>(Setting::new().variable(variable).ignore_empty_variable())?;
            if value.value().is_some() {
                return Ok(ci);
            }
        }
        let supported: Vec<&str> = Self::ALL.iter().map(|ci| ci.display_name()).collect();
        Err(usage_error(
            &["secret", "scan", "ci"],
            format_args!(
                "`secret scan ci` should only be used in a supported CI environment. Current CI \
                 is not detected or supported. Supported CIs: {}.",
                supported.join(", ")
            ),
        ))
    }

    /// The name of the CI in the error messages, such as `GITHUB ACTIONS`.
    fn display_name(self) -> &'static str {
        match self {
            Self::Gitlab => "GITLAB",
            Self::Travis => "TRAVIS",
            Self::Circleci => "CIRCLECI",
            Self::Jenkins => "JENKINS HOME",
            Self::Github => "GITHUB ACTIONS",
            Self::Bitbucket => "BITBUCKET PIPELINES",
            Self::Drone => "DRONE",
            Self::Harness => "HARNESS",
            Self::Azure => "AZURE PIPELINES",
        }
    }

    /// The name of the CI in the `GGShield-Ci-Mode` header, such as `GITHUB`.
    fn header_name(self) -> &'static str {
        match self {
            Self::Gitlab => "GITLAB",
            Self::Travis => "TRAVIS",
            Self::Circleci => "CIRCLECI",
            Self::Jenkins => "JENKINS",
            Self::Github => "GITHUB",
            Self::Bitbucket => "BITBUCKET",
            Self::Drone => "DRONE",
            Self::Harness => "HARNESS",
            Self::Azure => "AZURE",
        }
    }

    /// The scan mode of the scan requests: `ci/` and the display name of the CI.
    fn scan_mode(self) -> &'static str {
        match self {
            Self::Gitlab => "ci/GITLAB",
            Self::Travis => "ci/TRAVIS",
            Self::Circleci => "ci/CIRCLECI",
            Self::Jenkins => "ci/JENKINS HOME",
            Self::Github => "ci/GITHUB ACTIONS",
            Self::Bitbucket => "ci/BITBUCKET PIPELINES",
            Self::Drone => "ci/DRONE",
            Self::Harness => "ci/HARNESS",
            Self::Azure => "ci/AZURE PIPELINES",
        }
    }

    /// The variable that holds the commit the pipeline runs for.
    fn commit_variable(self) -> Option<&'static str> {
        match self {
            Self::Jenkins => Some("GIT_COMMIT"),
            Self::Circleci => Some("CIRCLE_SHA1"),
            Self::Travis => Some("TRAVIS_COMMIT"),
            Self::Gitlab => Some("CI_COMMIT_SHA"),
            Self::Github => Some("GITHUB_SHA"),
            Self::Azure => Some("BUILD_SOURCEVERSION"),
            Self::Bitbucket => Some("BITBUCKET_COMMIT"),
            Self::Drone | Self::Harness => None,
        }
    }

    /// The variable that holds the commit before the push, or the range of the
    /// push for CircleCI and Travis.
    fn previous_commit_variable(self) -> Option<&'static str> {
        match self {
            Self::Jenkins => Some("GIT_PREVIOUS_COMMIT"),
            Self::Circleci => Some("CIRCLE_RANGE"),
            Self::Travis => Some("TRAVIS_COMMIT_RANGE"),
            Self::Gitlab => Some("CI_COMMIT_BEFORE_SHA"),
            Self::Github => Some("GITHUB_PUSH_BASE_SHA"),
            Self::Drone | Self::Harness => Some("DRONE_COMMIT_BEFORE"),
            Self::Azure | Self::Bitbucket => None,
        }
    }

    /// The variable that holds the branch that a pull request targets.
    fn target_branch_variable(self) -> Option<&'static str> {
        match self {
            Self::Github => Some("GITHUB_BASE_REF"),
            Self::Gitlab => Some("CI_MERGE_REQUEST_TARGET_BRANCH_NAME"),
            Self::Jenkins => Some("CHANGE_TARGET"),
            Self::Azure => Some("SYSTEM_PULLREQUEST_TARGETBRANCHNAME"),
            Self::Bitbucket => Some("BITBUCKET_PR_DESTINATION_BRANCH"),
            Self::Drone | Self::Harness => Some("DRONE_COMMIT_BRANCH"),
            Self::Travis | Self::Circleci => None,
        }
    }

    /// Returns the range to scan from `previous`, the value of the previous commit
    /// variable: the value itself for CircleCI and Travis, else the range from
    /// `previous` to `base_commit`, and from the parent of `previous` for GitLab.
    fn previous_commit_range(self, previous: &str, base_commit: &str) -> String {
        match self {
            Self::Circleci | Self::Travis => previous.to_string(),
            Self::Gitlab => format!("{previous}~1..{base_commit}"),
            _ => format!("{previous}..{base_commit}"),
        }
    }
}

/// Scans the commits that triggered the pipeline of the CI that runs the command,
/// with the settings of `secret_scan_args`. `command` identifies the command in
/// the request headers and the reports. `fail_on_server_error` is the value that
/// the exit code policy of the command uses. Results are not cached, and
/// `.cache_ggshield` is left unchanged.
///
/// Fails outside a git repository, outside a supported CI, or if no commit is
/// found to scan. Returns the summary of the scan.
pub fn run(
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
    fail_on_server_error: bool,
) -> Result<Summary, Error> {
    let git = git(sources)?;
    let max_docs_per_commit = max_docs_per_commit(sources)?;
    let mut secret_scan_config = secret_scan_args.into_config(sources, config)?;
    secret_scan_config.fail_on_server_error = fail_on_server_error;
    let exclusions = Exclusions::new(secret_scan_config.ignored_paths.iter().map(String::as_str))?;
    services.require_token(&secret_scan_config.global)?;
    let ui = &services.ui;
    let repository = git.current_repository()?;
    let ci = SupportedCi::from_ci_env(sources)?;

    let commits = commits_to_scan(&repository, ci, sources, ui)?;
    ui.verbose(format_args!("Commits to scan: {}", commits.len()));

    let input = CommitRange::new(
        &repository,
        &exclusions,
        commits,
        max_docs_per_commit,
        ci.scan_mode(),
        None,
        sources,
    )?
    .with_ci_mode(ci.header_name());
    let telemetry = Telemetry::new(&command, &secret_scan_config.global)
        .with_scan_options(ScanOptions::from(&secret_scan_config));
    let required_scopes = secret_scan_config.required_token_scopes();
    let api_client = services
        .api_client(&secret_scan_config.global, &telemetry)
        .scopes(&required_scopes)
        .check()?;
    let scanner = Scanner::Api(ApiScanner::new(api_client, &secret_scan_config));
    let output_handlers = read_only_output_handlers(&secret_scan_config, command.id, &input, ui);
    Pipeline::new(None).run(&scanner, input, output_handlers)
}

/// Returns the commits to scan, oldest first: from the target branch, else from
/// the previous commit, else the base commit alone. Fails if none lists a commit.
fn commits_to_scan(
    repository: &Repository<'_>,
    ci: SupportedCi,
    sources: &Sources,
    ui: &Ui,
) -> Result<Vec<String>, Error> {
    let base_commit = read_variable(sources, ci.commit_variable())?
        .unwrap_or_else(|| DEFAULT_BASE_COMMIT.to_string());
    ui.verbose(format_args!("\tIdentified base commit as {base_commit}"));

    let target_branch = read_variable(sources, ci.target_branch_variable())?;
    if let Some(branch) = target_branch
        .as_deref()
        .filter(|branch| !branch.is_empty() && *branch != EMPTY_SHA)
    {
        ui.verbose(format_args!("\tIdentified target branch as {branch}"));
        let range = match repository.remotes()?.first() {
            Some(remote) => {
                ui.verbose(format_args!("\tUsing first remote {remote}."));
                fetch_target_branch(repository, remote, branch, ui)?;
                format!("{remote}/{branch}..{base_commit}")
            }
            None => {
                ui.verbose("\tNo remote found.");
                format!("{branch}..{base_commit}")
            }
        };
        let commits = commit_list(repository, &range, None)?;
        if !commits.is_empty() {
            return Ok(commits);
        }
    }

    let previous_commit = read_variable(sources, ci.previous_commit_variable())?;
    // A new branch on GitHub has no previous commit: its commits start after the
    // default branch.
    let previous_commit = if ci == SupportedCi::Github
        && previous_commit
            .as_deref()
            .is_none_or(|previous| previous == EMPTY_SHA)
    {
        read_variable(sources, Some("GITHUB_DEFAULT_BRANCH"))?
    } else {
        previous_commit
    };
    if let Some(previous) = previous_commit
        .as_deref()
        .filter(|previous| *previous != EMPTY_SHA && !previous.starts_with("..."))
    {
        ui.verbose(format_args!(
            "\tIdentified previous commit or commit range as {previous}"
        ));
        let range = ci.previous_commit_range(previous, &base_commit);
        let commits = commit_list(repository, &range, None)?;
        if !commits.is_empty() {
            return Ok(commits);
        }
    }

    let commits = commit_list(repository, &format!("{base_commit}~1..."), None)?;
    if !commits.is_empty() {
        return Ok(commits);
    }
    Err(
        Error::from(Cause::Failed("Unable to get commit range".into()))
            .context("Please submit an issue with the following info:")
            .context("Repository URL: <Fill if public>")
            .context(format!("CI_TYPE: {}", ci.display_name()))
            .context(format!(
                "TARGET_BRANCH: {}",
                target_branch.as_deref().unwrap_or("None")
            ))
            .context(format!(
                "PREVIOUS_COMMIT: {}",
                previous_commit.as_deref().unwrap_or("None")
            ))
            .context(format!("BASE_COMMIT: {base_commit}")),
    )
}

/// Returns the value of the variable `name`, empty or not, or `None` if there is
/// no name or the variable is unset.
fn read_variable(sources: &Sources, name: Option<&'static str>) -> Result<Option<String>, Error> {
    let Some(name) = name else {
        return Ok(None);
    };
    let setting = sources.setting::<String, _>(Setting::new().variable(name))?;
    Ok(setting.value().cloned())
}

/// Fetches `branch` from `remote`, so that a remote branch that a cached clone
/// holds is up to date. A fetch that fails or times out is logged, and the
/// command goes on.
fn fetch_target_branch(
    repository: &Repository<'_>,
    remote: &str,
    branch: &str,
    ui: &Ui,
) -> Result<(), Error> {
    ui.verbose(format_args!("\tFetching {branch} from {remote}"));
    match repository.fetch(remote, branch) {
        Ok(()) => Ok(()),
        Err(error @ (GitError::Failed { .. } | GitError::TimedOut(_))) => {
            warn!("Failed to fetch {branch} from {remote}: {error}");
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::CI_VARIABLES;

    /// GIVEN the variables that detect a supported CI
    /// WHEN they are looked up in the variables that tell that a CI runs
    /// THEN each of them is there, so the telemetry treats every supported CI
    /// as a CI.
    #[test]
    fn each_detection_variable_is_a_ci_variable() {
        for (variable, _) in SupportedCi::DETECTION_VARIABLES {
            assert!(CI_VARIABLES.contains(&variable), "{variable} is missing");
        }
    }

    /// GIVEN each supported CI
    /// WHEN its scan mode is compared with its display name
    /// THEN the scan mode is `ci/` and the display name.
    #[test]
    fn each_scan_mode_is_the_display_name_after_ci() {
        for ci in SupportedCi::ALL {
            assert_eq!(ci.scan_mode(), format!("ci/{}", ci.display_name()));
        }
    }
}
