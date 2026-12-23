//! `ggshield secret scan repo`: scans all the commits of a repository, given as a
//! folder or as a git URL.
use std::path::Path;
use std::sync::LazyLock;

use clap::Args;
use gg_fs::temp::TempDir;
use regex::Regex;

use crate::cli::{CommandInfo, usage_error};
use crate::config::{Config, Sources};
use crate::error::{Cause, Error};
use crate::git::{Git, GitError, Repository};
use crate::scan_pipeline::{
    ApiScanner, Exclusions, OutputHandler, Pipeline, ScanEvent, Scanner, Summary,
    output_handlers_in,
};
use crate::services::Services;
use crate::subcommands::git;
use crate::subcommands::secret::scan::commit_range::CommitRange;
use crate::subcommands::secret::scan::config::{SecretScanArgs, max_docs_per_commit};
use crate::telemetry::{ScanOptions, Telemetry};
use crate::utils::interrupt::CatchInterrupt;

/// The path of the command, for its usage errors.
const COMMAND_PATH: [&str; 3] = ["secret", "scan", "repo"];

/// The URL of a repository that can be cloned. It ends with `.git`, then optionally
/// with `/` or with a fragment.
///
/// Source: <https://github.com/jonschlinkert/is-git-url>, MIT license.
static GIT_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:git|ssh|https?|git@[-\w.]+):(//)?(.*?)(\.git)(/?|#[-\w.]+?)$")
        .expect("valid git URL pattern")
});

/// The hosts whose URLs often lack the `.git` suffix.
const KNOWN_HOSTS: [&str; 2] = ["gitlab.com", "github.com"];

/// Scan a REPOSITORY's commits at the given URL or path.
#[derive(Debug, Args)]
pub struct SecretScanRepoArgs {
    /// The clone URL or the path of the repository to scan.
    repository: String,
}

/// Scans the commits that any ref of the repository of `args` reaches, with the
/// settings of `secret_scan_args`. `command` identifies the command in the request
/// headers and the reports. For a folder inside a repository, the whole repository is
/// scanned.
///
/// A URL is cloned into a temporary directory, which is removed at the end, also
/// after Ctrl-C. `.cache_ggshield` is written in the given folder. For a URL, it is
/// written in the clone and removed with it.
///
/// Returns the summary of the scan. Fails with a usage error if the argument is
/// neither a folder of a repository nor a git URL, and with `Cause::Aborted` after
/// Ctrl-C.
pub fn run(
    args: SecretScanRepoArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
) -> Result<Summary, Error> {
    let interrupt = CatchInterrupt::new();
    let result = scan(
        args,
        secret_scan_args,
        sources,
        config,
        services,
        command,
        &interrupt,
    );
    let Err(error) = result else {
        return result;
    };
    // Ctrl-C also ends the git command in progress, whose error is then not the reason.
    if matches!(error.cause(), Cause::Git(_)) {
        interrupt.settle();
    }
    check_interrupt(&interrupt)?;
    Err(error)
}

/// Scans the repository of `args` until `interrupt` records Ctrl-C.
fn scan(
    args: SecretScanRepoArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
    interrupt: &CatchInterrupt,
) -> Result<Summary, Error> {
    let git = git(sources)?;
    let secret_scan_config = secret_scan_args.into_config(sources, config)?;
    let exclusions = Exclusions::new(secret_scan_config.ignored_paths.iter().map(String::as_str))?;
    services.require_token(&secret_scan_config.global)?;

    let target = Target::new(&args.repository, &git)?;
    let repository = open_repository(&git, target.directory())?;
    let commits = match repository.all_commits() {
        Ok(commits) => commits,
        Err(GitError::Failed { .. }) => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    let input = CommitRange::new(
        &repository,
        &exclusions,
        commits,
        max_docs_per_commit(sources)?,
        "repo",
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
    let output_handlers = output_handlers_in(
        target.directory(),
        &secret_scan_config,
        command.id,
        &input,
        &services.ui,
    );
    let output_handlers = (AbortOnInterrupt { interrupt }, output_handlers);
    Pipeline::new(None).run(&scanner, input, output_handlers)
}

/// The directory that holds the repository to scan.
enum Target<'argument> {
    /// A folder given by the user.
    Folder(&'argument Path),
    /// The clone of a URL, removed when the target is dropped.
    Clone(TempDir),
}

impl<'argument> Target<'argument> {
    /// Returns the folder `repository`, or the clone of the URL `repository`. An empty
    /// `repository` is the current directory, as in Python.
    fn new(repository: &'argument str, git: &Git) -> Result<Self, Error> {
        let path = Path::new(if repository.is_empty() {
            "."
        } else {
            repository
        });
        if path.is_dir() {
            return Ok(Self::Folder(path));
        }
        if !GIT_URL.is_match(repository) {
            return Err(usage_error(
                &COMMAND_PATH,
                not_a_repository_message(repository),
            ));
        }
        let clone = TempDir::new("ggshield-")?;
        git.clone_mirror(repository, clone.path())?;
        Ok(Self::Clone(clone))
    }

    fn directory(&self) -> &Path {
        match self {
            Self::Folder(path) => path,
            Self::Clone(clone) => clone.path(),
        }
    }
}

/// Ends the scan at the first event after Ctrl-C.
struct AbortOnInterrupt<'interrupt> {
    interrupt: &'interrupt CatchInterrupt,
}

impl OutputHandler for AbortOnInterrupt<'_> {
    fn on_event(&mut self, _event: &ScanEvent) -> Result<(), Error> {
        check_interrupt(self.interrupt)
    }

    fn process_scan(self, _summary: &Summary) -> Result<(), Error> {
        check_interrupt(self.interrupt)
    }
}

/// Fails with `Cause::Aborted` if `interrupt` recorded Ctrl-C.
fn check_interrupt(interrupt: &CatchInterrupt) -> Result<(), Error> {
    if interrupt.interrupted() {
        return Err(Cause::Aborted.into());
    }
    Ok(())
}

/// Returns the repository that contains `directory`, opened at its root.
fn open_repository<'git>(git: &'git Git, directory: &Path) -> Result<Repository<'git>, Error> {
    match git.repository(directory) {
        // Git reads the paths of a commit from the directory it runs in.
        Ok(repository) => Ok(git.repository(&repository.root()?)?),
        Err(GitError::NotARepository) => Err(usage_error(
            &COMMAND_PATH,
            format!("{} is not a git repository", directory.display()),
        )),
        Err(error) => Err(error.into()),
    }
}

/// Returns the usage error message for `repository`, which cannot be scanned.
fn not_a_repository_message(repository: &str) -> String {
    if KNOWN_HOSTS.iter().any(|host| repository.contains(host)) {
        format!("{repository} doesn't seem to be a valid git URL.\nDid you mean {repository}.git?")
    } else {
        format!("{repository} is neither a valid path nor a git URL")
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN an argument that is not a folder
    /// WHEN it is matched against the pattern of a git URL
    /// THEN only a URL that ends with `.git`, a `/` or a fragment after it, matches.
    #[parameterized(
        https = { "https://github.com/org/repo.git", true },
        scp_like = { "git@github.com:org/repo.git", true },
        trailing_slash = { "https://github.com/org/repo.git/", true },
        fragment = { "https://github.com/org/repo.git#v1.0", true },
        no_suffix = { "https://github.com/org/repo", false },
        text_before = { "see https://github.com/org/repo.git", false },
        other_scheme = { "file:///org/repo.git", false },
    )]
    fn only_a_git_url_is_cloned(argument: &str, expected: bool) {
        assert_eq!(GIT_URL.is_match(argument), expected);
    }
}
