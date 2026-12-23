//! The git executable, and the repositories that it reads.

use std::collections::HashMap;
use std::env::{current_dir, join_paths, split_paths, var_os};
use std::ffi::{OsStr, OsString};
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{LazyLock, OnceLock};
use std::thread::{JoinHandle, spawn};
use std::time::Duration;

use gg_fs::paths::canonicalize;
use gg_fs::{FindOptions, ReadOptions, find_executable, find_executable_with, read_with};
use regex::Regex;
use tracing::debug;
use wait_timeout::ChildExt;

use crate::git::{
    CommitInformation, PatchFileInfo, PatchParseError, hide_url_credentials,
    parse_commit_information,
};

/// The largest number of paths that one git command receives.
pub const MAX_FILES_PER_GIT_COMMAND: usize = 100;

/// The git of the Xcode Command Line Tools, on macOS.
const MACOS_COMMAND_LINE_TOOLS_GIT: &str = "/Library/Developer/CommandLineTools/usr/bin/git";

/// How long a command that lists the files of a working tree may run. It can take
/// long in a large repository, so `GitOptions::timeout` does not apply.
const LIST_FILES_TIMEOUT: Duration = Duration::from_secs(600);

/// The mode of a submodule in the output of `git ls-files --stage`.
const SUBMODULE_MODE: &[u8] = b"160000";

/// Options that older git rejects, with the first git version that accepts them.
const OPTION_MIN_VERSIONS: [(&str, (u32, u32)); 2] = [
    ("--end-of-options", (2, 24)),
    ("--recurse-submodules", (2, 11)),
];

/// A line of `git remote -v` that gives the fetch URL of a remote.
static REMOTE_FETCH_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*)\t(.*) \(fetch\)$").expect("valid remote line pattern"));

/// The options and environment every git command runs with.
///
/// Every command runs with `core.quotePath=false` and `safe.directory=*` and
/// with messages in English. The commands of a `Repository` run without the
/// global and system git config: the global config is replaced with the file of
/// `GitOptions::global_config`, if it is set. The commands of a `UserConfig` read
/// the git config that git finds itself.
#[derive(Debug)]
pub struct Git {
    options: GitOptions,
    /// Read the first time a command needs a recent git. `None` if `git
    /// --version` could not be read.
    version: OnceLock<Option<GitVersion>>,
}

/// The version of git, from `git --version`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GitVersion {
    major_minor: (u32, u32),
    /// As git prints it, such as `2.45.1.windows.1`.
    text: String,
}

/// The settings of every git command.
#[derive(Debug)]
pub struct GitOptions {
    /// How long a git command may run before it is killed.
    pub timeout: Duration,
    /// The file that replaces the global git config. Empty for none.
    pub global_config: OsString,
}

/// Why a git command could not run, or failed.
#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("ggshield requires git: {0}. Install git and run the command again.")]
    NotFound(&'static str),
    #[error("Not a git directory.")]
    NotARepository,
    #[error(
        "Git command failed because of a dubious ownership in repository.\n\
         If you still want to run ggshield, make sure you mark the current repository \
         as safe for git with:\n   git config --global --add safe.directory <YOUR_REPO>"
    )]
    DubiousOwnership,
    #[error("Command '{command}' returned non-zero exit status {status}.")]
    Failed { command: String, status: i32 },
    /// Git could not clone `url`, which is given without its credentials. `message` is
    /// what git printed.
    #[error("Could not clone {url}: {message}")]
    CloneFailed { url: String, message: String },
    #[error("Command \"{0}\" timed out")]
    TimedOut(String),
    #[error("This command needs git {}.{} or newer. Found git {found}.", .required.0, .required.1)]
    TooOld { required: (u32, u32), found: String },
    /// Git does not know a revision of the command.
    #[error("Command '{0}' named an unknown revision.")]
    BadRevision(String),
    #[error("Unexpected output of command '{0}'")]
    UnexpectedOutput(String),
    /// The patch of `revision` could not be parsed.
    #[error("Could not parse patch (sha: {revision}): {source}")]
    InvalidPatch {
        revision: String,
        #[source]
        source: PatchParseError,
    },
    #[error("cannot run git")]
    Io(#[source] io::Error),
    #[error("cannot read the current directory")]
    CurrentDirectory(#[source] io::Error),
}

/// Where `Repository::file_shas` reads the files from.
pub enum Tree<'reference> {
    /// The index, with the staged content.
    Index,
    /// The tree of a commit, such as `HEAD` or `MERGE_HEAD`.
    Commit(&'reference str),
}

/// A git repository, the git executable, and the directory its git commands run
/// in.
pub struct Repository<'git> {
    runner: Runner<'git>,
}

/// Runs the git executable in a directory, with the options of a `Git`.
pub(super) struct Runner<'git> {
    git: &'git Git,
    executable: PathBuf,
    directory: PathBuf,
    config: ConfigFiles,
    /// How long a command may run before it is killed.
    timeout: Duration,
}

/// The git config files that the commands of a `Runner` read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfigFiles {
    /// The config of the repository, and the global config of `GitOptions`.
    Isolated,
    /// The files that git finds itself, as for the person who runs it.
    User,
}

impl Git {
    /// Returns the git whose commands run with `options`.
    pub fn new(options: GitOptions) -> Self {
        Self {
            options,
            version: OnceLock::new(),
        }
    }

    /// The repository of the current directory. See [`Git::repository`].
    pub fn current_repository(&self) -> Result<Repository<'_>, GitError> {
        let directory = current_dir().map_err(GitError::CurrentDirectory)?;
        self.repository(&directory)
    }

    /// The repository whose working tree or git directory contains `directory`.
    /// Git commands of the repository run in `directory`.
    ///
    /// Finds git on the PATH first. If the git found is the macOS Command Line
    /// Tools stub and the tools are not installed, the next git on the PATH is
    /// used. Fails if no git is found, or if the git found is in the current
    /// directory and the current directory is not on the PATH.
    pub fn repository(&self, directory: &Path) -> Result<Repository<'_>, GitError> {
        let repository = Repository {
            runner: Runner::new(self, directory.to_path_buf(), ConfigFiles::Isolated)?,
        };
        match repository.runner.run(["rev-parse", "--git-dir"]) {
            Ok(_) => Ok(repository),
            Err(GitError::Failed { .. }) => Err(GitError::NotARepository),
            Err(error) => Err(error),
        }
    }

    /// Clones all the refs of the repository at `url` into `directory`, an empty
    /// directory, as a bare repository. A URL that starts with `-` is not read as an
    /// option. Fails with `GitError::CloneFailed` if git cannot clone it.
    pub fn clone_mirror(&self, url: &str, directory: &Path) -> Result<(), GitError> {
        let current_directory = current_dir().map_err(GitError::CurrentDirectory)?;
        let runner = Runner::new(self, current_directory, ConfigFiles::Isolated)?;
        let output = runner.output([
            OsStr::new("clone"),
            OsStr::new("--quiet"),
            OsStr::new("--mirror"),
            OsStr::new("--end-of-options"),
            OsStr::new(url),
            directory.as_os_str(),
        ])?;
        if !output.status.success() {
            return Err(GitError::CloneFailed {
                url: hide_url_credentials(url),
                message: output.stderr.trim().to_string(),
            });
        }
        Ok(())
    }
}

impl Repository<'_> {
    /// The value of `key` in the config of the repository only, or `None` if it
    /// is unset.
    pub fn local_config_value(&self, key: &str) -> Result<Option<String>, GitError> {
        config_value(self.runner.run(["config", "--local", "--get", key]))
    }

    /// The root of the working tree, or the git directory of a bare repository.
    pub fn root(&self) -> Result<PathBuf, GitError> {
        match self.runner.run(["rev-parse", "--show-toplevel"]) {
            Ok(top_level) => Ok(PathBuf::from(top_level)),
            Err(GitError::Failed { .. }) => {
                let git_dir = self
                    .runner
                    .directory
                    .join(self.runner.run(["rev-parse", "--git-dir"])?);
                canonicalize(git_dir).map_err(|error| GitError::Io(io::Error::other(error)))
            }
            Err(error) => Err(error),
        }
    }

    /// Whether `reference` names an object, such as `MERGE_HEAD` during a merge.
    pub fn has_reference(&self, reference: &str) -> Result<bool, GitError> {
        match self.runner.run(["rev-parse", "--verify", "-q", reference]) {
            Ok(_) => Ok(true),
            Err(GitError::Failed { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The paths of the staged changes, relative to the root of the working
    /// tree.
    pub fn staged_paths(&self) -> Result<Vec<String>, GitError> {
        let output = self.runner.run(["diff", "--name-only", "--staged", "-z"])?;
        Ok(nul_terminated(&output).map(str::to_string).collect())
    }

    /// The files below the directory of the repository that git tracks or does not
    /// ignore, those of its submodules included. A tracked file that was deleted is
    /// listed too.
    pub fn unignored_files(&self) -> Result<Vec<PathBuf>, GitError> {
        let directory = &self.runner.directory;
        let tracked = self
            .runner
            .listing_files_in(directory)
            .run_nul_terminated(&["ls-files", "--recurse-submodules", "-z"])?;
        let mut files: Vec<PathBuf> = tracked
            .iter()
            .map(|path| join_git_path(directory, path))
            .collect();
        // Git does not list the untracked files of submodules, so each submodule is
        // read on its own.
        let mut directories = vec![directory.clone()];
        while let Some(directory) = directories.pop() {
            let runner = self.runner.listing_files_in(&directory);
            let untracked =
                runner.run_nul_terminated(&["ls-files", "--others", "--exclude-standard", "-z"])?;
            files.extend(untracked.iter().map(|path| join_git_path(&directory, path)));
            let entries = runner.run_nul_terminated(&["ls-files", "--stage", "-z"])?;
            let submodules = entries
                .iter()
                .filter(|entry| entry.starts_with(SUBMODULE_MODE))
                .filter_map(|entry| entry.splitn(2, |byte| *byte == b'\t').nth(1))
                .map(|path| join_git_path(&directory, path))
                // A submodule that is not checked out has no files.
                .filter(|submodule| submodule.join(".git").exists());
            directories.extend(submodules);
        }
        Ok(files)
    }

    /// The SHA of each of `paths` in `tree`. A path that `tree` does not hold
    /// has no entry.
    pub fn file_shas(
        &self,
        tree: Tree<'_>,
        paths: &[String],
    ) -> Result<HashMap<String, String>, GitError> {
        let mut shas = HashMap::new();
        for batch in paths.chunks(MAX_FILES_PER_GIT_COMMAND) {
            let (mut arguments, sha_field) = match tree {
                Tree::Index => (vec!["ls-files", "--stage", "-z", "--"], 1),
                Tree::Commit(reference) => {
                    (vec!["ls-tree", "-z", "--end-of-options", reference], 2)
                }
            };
            arguments.extend(batch.iter().map(String::as_str));
            let output = self.runner.run(&arguments)?;
            for line in nul_terminated(&output) {
                let Some((path, sha)) = path_and_field(line, sha_field) else {
                    return Err(GitError::UnexpectedOutput(arguments.join(" ")));
                };
                shas.insert(path.to_string(), sha.to_string());
            }
        }
        Ok(shas)
    }

    /// The patch of the staged changes, in the format that `parse_patch`
    /// reads. With `paths`, the patch covers these paths only. Without paths, it
    /// covers all the staged changes, as `git diff` does. `paths` holds at most
    /// `MAX_FILES_PER_GIT_COMMAND` paths. The caller splits longer lists. As for
    /// every git command, the whitespace at the end of the output is removed, so
    /// the last line of the patch loses its trailing whitespace.
    pub fn staged_patch(&self, paths: &[String]) -> Result<String, GitError> {
        let mut arguments = vec!["diff", "--staged", "--raw", "-z", "--patch", "--"];
        arguments.extend(paths.iter().map(String::as_str));
        self.runner.run(&arguments)
    }

    /// The author, date and changed files of `commit`, from `git show --raw -z`.
    pub fn commit_information(&self, commit: &str) -> Result<CommitInformation, GitError> {
        let output = self
            .runner
            .run(["show", "--raw", "-z", "--end-of-options", commit])?;
        parse_commit_information(&output).map_err(|source| GitError::InvalidPatch {
            revision: commit.to_string(),
            source,
        })
    }

    /// The patch of `files` in `commit`, in the format that `parse_patch` reads.
    /// Their paths are read from the root of the repository, whatever the directory
    /// git runs in, and name one file each, whatever their characters. A renamed or
    /// copied file is passed with its old path too, so that git shows the change and
    /// not a new file. `files` holds at most `MAX_FILES_PER_GIT_COMMAND` paths, the
    /// old paths included. The caller splits longer lists.
    pub fn commit_patch(&self, commit: &str, files: &[PatchFileInfo]) -> Result<String, GitError> {
        // `GIT_LITERAL_PATHSPECS` would turn off the prefix of the paths.
        let options = [
            "--no-literal-pathspecs",
            "show",
            commit,
            "--raw",
            "-z",
            "--patch",
            "--",
        ];
        let paths = files
            .iter()
            .flat_map(|file| file.old_path.iter().chain([&file.path]))
            .map(|path| format!(":(top,literal){path}"));
        self.runner
            .run(options.map(String::from).into_iter().chain(paths))
    }

    /// The commits of `revisions`, oldest first, as `git rev-list` lists them.
    /// With `max_count`, only the newest `max_count` commits. Fails with
    /// `GitError::BadRevision` if git does not know one of `revisions`.
    pub fn commits(
        &self,
        revisions: &[&str],
        max_count: Option<usize>,
    ) -> Result<Vec<String>, GitError> {
        let max_count = max_count.map(|count| count.to_string());
        let mut arguments = vec!["rev-list", "--reverse"];
        if let Some(count) = &max_count {
            arguments.extend(["--max-count", count]);
        }
        arguments.push("--end-of-options");
        arguments.extend(revisions);
        // Without paths after `--`, git names an unknown revision instead of an
        // ambiguous argument.
        arguments.push("--");
        let output = self.runner.output(&arguments)?;
        if !output.status.success() && output.stderr.contains("bad revision") {
            return Err(GitError::BadRevision(output.command_line));
        }
        Ok(lines(&output.into_stdout()?))
    }

    /// The commits that any ref reaches, oldest first.
    pub fn all_commits(&self) -> Result<Vec<String>, GitError> {
        Ok(lines(&self.runner.run([
            "rev-list",
            "--reverse",
            "--all",
            "--",
        ])?))
    }

    /// The ancestors of `commit`, `commit` included, that no ref of `remote`
    /// reaches, oldest first in topological order.
    pub fn commits_not_on_remote(
        &self,
        commit: &str,
        remote: &str,
    ) -> Result<Vec<String>, GitError> {
        self.commits_not_on(commit, &format!("--remotes={remote}"))
    }

    /// The ancestors of `commit`, `commit` included, that no local branch
    /// reaches, oldest first in topological order.
    pub fn commits_not_on_branches(&self, commit: &str) -> Result<Vec<String>, GitError> {
        self.commits_not_on(commit, "--branches")
    }

    /// The ancestors of `commit`, `commit` included, that no ref of `refs`
    /// reaches, oldest first in topological order. `refs` is an option of `git
    /// rev-list` that selects refs, such as `--branches`.
    fn commits_not_on(&self, commit: &str, refs: &str) -> Result<Vec<String>, GitError> {
        let output = self.runner.run([
            "rev-list",
            commit,
            "--topo-order",
            "--reverse",
            "--not",
            refs,
        ])?;
        Ok(lines(&output))
    }

    /// The names of the remotes, in the order of `git remote`.
    pub fn remotes(&self) -> Result<Vec<String>, GitError> {
        Ok(lines(&self.runner.run(["remote"])?))
    }

    /// Fetches `branch` from `remote`. A remote or a branch that starts with `-` is
    /// not read as an option.
    pub fn fetch(&self, remote: &str, branch: &str) -> Result<(), GitError> {
        self.runner
            .run(["fetch", "--end-of-options", remote, branch])
            .map(drop)
    }

    /// The fetch URL of the `origin` remote, or else of the last remote. `None`
    /// without a remote.
    pub fn remote_url(&self) -> Result<Option<String>, GitError> {
        let output = self.runner.run(["remote", "-v"])?;
        let mut url = None;
        for line in output.lines() {
            if let Some(captures) = REMOTE_FETCH_LINE.captures(line) {
                url = Some(captures[2].to_string());
                if &captures[1] == "origin" {
                    break;
                }
            }
        }
        Ok(url.filter(|url| !url.is_empty()))
    }
}

impl Runner<'_> {
    /// Looks git up on `PATH` and returns a runner in `directory` that reads
    /// `config`. Fails if no git is found.
    pub(super) fn new<'git>(
        git: &'git Git,
        directory: PathBuf,
        config: ConfigFiles,
    ) -> Result<Runner<'git>, GitError> {
        let executable = look_up_git()?;
        debug!(executable = %executable.display(), "found git");
        Ok(Runner {
            git,
            executable,
            directory,
            config,
            timeout: git.options.timeout,
        })
    }

    /// Returns a runner of the same git in `directory`, for commands that list
    /// files: they may run for `LIST_FILES_TIMEOUT`.
    fn listing_files_in(&self, directory: &Path) -> Self {
        Self {
            git: self.git,
            executable: self.executable.clone(),
            directory: directory.to_path_buf(),
            config: self.config,
            timeout: LIST_FILES_TIMEOUT,
        }
    }

    /// Runs git with `arguments` in the directory of the runner and returns
    /// its output, without the trailing whitespace. Bytes that are not UTF-8 are
    /// left out.
    pub(super) fn run<I, S>(&self, arguments: I) -> Result<String, GitError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.output(arguments)?.into_stdout()
    }

    /// Runs git with `arguments` in the directory of the runner and returns the items
    /// of its output that each end with a NUL byte, as git printed them.
    fn run_nul_terminated(&self, arguments: &[&str]) -> Result<Vec<Vec<u8>>, GitError> {
        let output = self.output(arguments)?.into_stdout_bytes()?;
        let mut items: Vec<Vec<u8>> = output
            .split(|byte| *byte == 0)
            .map(<[u8]>::to_vec)
            .collect();
        items.pop();
        Ok(items)
    }

    /// Runs git with `arguments` in the directory of the runner and returns
    /// what it printed, whether it succeeded or not. The credentials of URLs are
    /// hidden in the command line and in the messages of git. Fails if git cannot run
    /// or times out.
    fn output<I, S>(&self, arguments: I) -> Result<GitOutput, GitError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let arguments: Vec<OsString> = arguments
            .into_iter()
            .map(|argument| argument.as_ref().to_os_string())
            .collect();
        let command_line = arguments
            .iter()
            .map(|argument| argument.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        let command_line = hide_url_credentials(&command_line);
        self.check_version(&arguments)?;
        debug!(command = %command_line, timeout = ?self.timeout, "running git");

        let mut command = Command::new(&self.executable);
        command.args(["-c", "core.quotePath=false", "-c", "safe.directory=*"]);
        if cfg!(windows) {
            command.args(["-c", "core.longpaths=true"]);
        }
        command
            .args(&arguments)
            .current_dir(&self.directory)
            .env("LANG", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if self.config == ConfigFiles::Isolated {
            command
                .env("GIT_CONFIG_GLOBAL", &self.git.options.global_config)
                .env("GIT_CONFIG_SYSTEM", "");
        }
        let mut child = command.spawn().map_err(GitError::Io)?;
        let stdout = read_in_background(child.stdout.take());
        let stderr = read_in_background(child.stderr.take());
        // Checked before the output is joined: a program that git started can
        // keep the pipes open after git is killed.
        let status = wait(child, self.timeout).map_err(|error| match error.kind() {
            ErrorKind::TimedOut => GitError::TimedOut(command_line.clone()),
            _ => GitError::Io(error),
        })?;
        let stdout = stdout.join().unwrap_or_default();
        let stderr = decode(&stderr.join().unwrap_or_default());
        let stderr = hide_url_credentials(&stderr);
        if !stderr.is_empty() {
            debug!(command = %command_line, %stderr, "git wrote to stderr");
        }
        Ok(GitOutput {
            command_line,
            status,
            stdout,
            stderr,
        })
    }
}

impl Runner<'_> {
    /// Fails if `arguments` hold an option that this git is too old for. Paths
    /// after `--` are not options. The version is read once, and only for such an
    /// option.
    fn check_version(&self, arguments: &[OsString]) -> Result<(), GitError> {
        let Some(required) = arguments
            .iter()
            .take_while(|argument| argument.as_os_str() != OsStr::new("--"))
            .filter_map(|argument| {
                OPTION_MIN_VERSIONS
                    .iter()
                    .find(|(option, _)| argument.as_os_str() == OsStr::new(option))
                    .map(|(_, version)| *version)
            })
            .max()
        else {
            return Ok(());
        };
        let version = self.git.version.get_or_init(|| {
            let output = self.output(["--version"]).ok()?;
            output
                .status
                .success()
                .then(|| parse_version(&decode(&output.stdout)))
                .flatten()
        });
        match version {
            Some(version) if version.major_minor < required => Err(GitError::TooOld {
                required,
                found: version.text.clone(),
            }),
            _ => Ok(()),
        }
    }
}

/// Returns the version that `git --version` printed, or `None` if `output` is
/// not a git version.
fn parse_version(output: &str) -> Option<GitVersion> {
    let text = output
        .strip_prefix("git version ")?
        .split_whitespace()
        .next()?;
    let mut numbers = text.split('.');
    let major = numbers.next()?.parse().ok()?;
    let minor: String = numbers
        .next()?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    Some(GitVersion {
        major_minor: (major, minor.parse().ok()?),
        text: text.to_string(),
    })
}

/// What a git command printed, and how it ended.
struct GitOutput {
    command_line: String,
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: String,
}

impl GitOutput {
    /// Returns the output without the trailing whitespace and the bytes that are not
    /// UTF-8, or the failure of the command.
    fn into_stdout(self) -> Result<String, GitError> {
        let stdout = self.into_stdout_bytes()?;
        Ok(decode(&stdout).trim_end().to_string())
    }

    /// Returns the output as git printed it, or the failure of the command.
    fn into_stdout_bytes(self) -> Result<Vec<u8>, GitError> {
        if !self.status.success() {
            if self
                .stderr
                .contains("detected dubious ownership in repository")
            {
                return Err(GitError::DubiousOwnership);
            }
            return Err(GitError::Failed {
                command: self.command_line,
                status: self.status.code().unwrap_or(-1),
            });
        }
        Ok(self.stdout)
    }
}

/// Returns the status of `child`. If it runs longer than `timeout`, kills it and
/// fails with an error of kind `ErrorKind::TimedOut`.
fn wait(mut child: Child, timeout: Duration) -> io::Result<ExitStatus> {
    match child.wait_timeout(timeout)? {
        Some(status) => Ok(status),
        None => {
            child.kill()?;
            child.wait()?;
            Err(io::Error::from(ErrorKind::TimedOut))
        }
    }
}

/// Reads all of `pipe` in a thread, so that a child that fills one pipe does not
/// block while the other is read.
fn read_in_background(pipe: Option<impl Read + Send + 'static>) -> JoinHandle<Vec<u8>> {
    spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        bytes
    })
}

/// Returns `bytes` as text, without the bytes that are not UTF-8.
fn decode(bytes: &[u8]) -> String {
    bytes.utf8_chunks().map(|chunk| chunk.valid()).collect()
}

/// Returns the value that `git config --get` printed, or `None` if the command
/// failed, as it does for a key that is unset.
// The result is nested: `None` is an unset key, which the caller replaces with a
// default, and an error is a git that could not run, which fails the command.
pub(super) fn config_value(output: Result<String, GitError>) -> Result<Option<String>, GitError> {
    match output {
        Ok(value) => Ok(Some(value)),
        Err(GitError::Failed { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Returns the lines of `output` that are not empty.
fn lines(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// Returns the items of `output` that each end with a NUL byte. Text after the
/// last NUL byte is left out.
fn nul_terminated(output: &str) -> impl Iterator<Item = &str> {
    let mut items: Vec<&str> = output.split('\0').collect();
    items.pop();
    items.into_iter()
}

/// Returns the path of a line of `git ls-files --stage -z` or `git ls-tree -z`,
/// which follows the first tab as it is, and the field at `index` of the
/// whitespace-separated fields before the tab.
fn path_and_field(line: &str, index: usize) -> Option<(&str, &str)> {
    let (fields, path) = line.split_once('\t')?;
    Some((path, fields.split_whitespace().nth(index)?))
}

/// Returns the git executable of the PATH. The current directory is searched
/// only when an entry of the PATH names it.
fn look_up_git() -> Result<PathBuf, GitError> {
    let git = find_executable("git")
        .map_err(|_| GitError::NotFound("unable to find git executable in PATH/PATHEXT"))?;
    if !is_macos_command_line_tools_stub(&git) {
        return Ok(git);
    }
    let stub = GitError::NotFound(
        "git is the Xcode Command Line Tools stub and the tools are not installed",
    );
    let path = var_os("PATH").unwrap_or_default();
    let entries: Vec<PathBuf> = split_paths(&path)
        .filter(|entry| {
            !entry.as_os_str().is_empty() && Some(absolute(entry).as_path()) != git.parent()
        })
        .collect();
    let Ok(other) = join_paths(entries) else {
        return Err(stub);
    };
    find_executable_with("git", &FindOptions { path: Some(other) }).map_err(|_| stub)
}

/// Returns `path` as an absolute path, without resolving links.
fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Whether `git` is the macOS stub that asks to install the Command Line Tools,
/// and the tools are not installed. Running it would open that prompt.
fn is_macos_command_line_tools_stub(git: &Path) -> bool {
    if !cfg!(target_os = "macos") || macos_developer_git_exists() {
        return false;
    }
    let options = ReadOptions {
        cap: 256 * 1024,
        stop_at_cap: true,
        ..ReadOptions::default()
    };
    read_with(git, &options).is_ok_and(|header| {
        header
            .windows(b"libxcselect".len())
            .any(|window| window == b"libxcselect")
    })
}

/// Whether a git is installed behind the macOS stub. A failure to tell counts
/// as yes, so that a working git stays usable.
fn macos_developer_git_exists() -> bool {
    if Path::new(MACOS_COMMAND_LINE_TOOLS_GIT).exists() {
        return true;
    }
    let child = Command::new("/usr/bin/xcode-select")
        .arg("-p")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return true;
    };
    let stdout = read_in_background(child.stdout.take());
    let Ok(status) = wait(child, Duration::from_secs(1)) else {
        return true;
    };
    if !status.success() {
        return false;
    }
    let developer_directory = decode(&stdout.join().unwrap_or_default());
    let developer_directory = developer_directory.trim();
    !developer_directory.is_empty() && Path::new(developer_directory).join("usr/bin/git").exists()
}

/// Joins `path`, as git prints it, to `directory`. Git separates the components with
/// `/`, on Windows too.
fn join_git_path(directory: &Path, path: &[u8]) -> PathBuf {
    #[cfg(unix)]
    let path = Path::new(<OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(path));
    // Git for Windows prints paths in UTF-8.
    #[cfg(windows)]
    let path = String::from_utf8_lossy(path);
    #[cfg(windows)]
    let path = Path::new(path.as_ref());
    let mut joined = directory.to_path_buf();
    joined.extend(path.components());
    joined
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN a path that git printed
    /// WHEN it is joined to a directory
    /// THEN it has the separator of the platform.
    #[test]
    fn a_git_path_gets_the_separator_of_the_platform() {
        let joined = join_git_path(Path::new("work"), "src/clé.env".as_bytes());

        let separator = std::path::MAIN_SEPARATOR;
        assert_eq!(
            joined.to_str(),
            Some(format!("work{separator}src{separator}clé.env").as_str())
        );
    }

    /// GIVEN a path that git printed, with a byte that is not UTF-8
    /// WHEN it is joined to a directory
    /// THEN the byte is kept, so that the file is found.
    #[cfg(unix)]
    #[test]
    fn a_git_path_that_is_not_utf8_is_kept() {
        let joined = join_git_path(Path::new("work"), b"cl\xE9.env");

        assert_eq!(joined.as_os_str().as_encoded_bytes(), b"work/cl\xE9.env");
    }

    /// GIVEN what `git --version` printed
    /// WHEN the version is read from it
    /// THEN its major and minor numbers and its text are returned, or `None` if
    /// it is not a git version.
    #[parameterized(
        old = { "git version 1.8.3.1", Some(((1, 8), "1.8.3.1")) },
        apple = { "git version 2.39.3 (Apple Git-146)", Some(((2, 39), "2.39.3")) },
        windows = { "git version 2.45.1.windows.1", Some(((2, 45), "2.45.1.windows.1")) },
        not_git = { "not git", None },
        no_minor = { "git version 2", None },
    )]
    fn the_version_of_git_is_read(output: &str, expected: Option<((u32, u32), &str)>) {
        let expected = expected.map(|(major_minor, text)| GitVersion {
            major_minor,
            text: text.to_string(),
        });
        assert_eq!(parse_version(output), expected);
    }

    /// GIVEN a line of `git ls-files --stage -z` or `git ls-tree -z`
    /// WHEN its path and a field before the path are read
    /// THEN the path is kept as it is, whitespace included.
    #[parameterized(
        plain = { "100644 abc 0\tconfig.env", 1, Some(("config.env", "abc")) },
        spaces_in_name = { "100644 abc 0\ta b.env", 1, Some(("a b.env", "abc")) },
        leading_space = { "100644 abc 0\t lead.env ", 1, Some((" lead.env ", "abc")) },
        tree_entry = { "100644 blob abc\tconfig.env", 2, Some(("config.env", "abc")) },
        no_tab = { "100644 abc 0 config.env", 1, None },
        missing_field = { "100644\tconfig.env", 1, None },
    )]
    fn the_path_and_a_field_of_a_line_are_read(
        line: &str,
        index: usize,
        expected: Option<(&str, &str)>,
    ) {
        assert_eq!(path_and_field(line, index), expected);
    }

    /// A runner of a fake git that prints `version` for `--version` and writes
    /// its arguments to the `ran` file of `directory` for any other command.
    #[cfg(unix)]
    fn fake_git_runner<'git>(git: &'git Git, directory: &Path, version: &str) -> Runner<'git> {
        use std::os::unix::fs::PermissionsExt;

        let executable = directory.join("git");
        std::fs::write(
            &executable,
            format!(
                "#!/bin/sh\nshift 4\nif [ \"$1\" = --version ]; then echo 'git version {version}'; \
                 else echo \"$@\" >> \"$(dirname \"$0\")/ran\"; fi\n"
            ),
        )
        .expect("write the fake git");
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755))
            .expect("make the fake git executable");
        // A child that another test thread forks holds the script open for writing
        // until it execs: once one run succeeds, no writer is left.
        for _ in 0..100 {
            match Command::new(&executable)
                .args(["-c", "", "-c", "", "--version"])
                .stdout(Stdio::null())
                .status()
            {
                Err(error) if error.kind() == ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => {
                    result.expect("run the fake git");
                    break;
                }
            }
        }
        Runner {
            git,
            executable,
            directory: directory.to_path_buf(),
            config: ConfigFiles::Isolated,
            timeout: git.options.timeout,
        }
    }

    #[cfg(unix)]
    fn test_git() -> Git {
        Git::new(GitOptions {
            timeout: Duration::from_secs(10),
            global_config: OsString::new(),
        })
    }

    /// GIVEN a git older than the first version that accepts an option
    /// WHEN a command with that option runs
    /// THEN git does not run it and the error names the version the option needs.
    #[cfg(unix)]
    #[parameterized(
        end_of_options = { "1.8.3.1", &["rev-list", "--end-of-options", "HEAD"], (2, 24) },
        last_without_it = { "2.23.4", &["show", "--end-of-options", "HEAD"], (2, 24) },
        recurse_submodules = { "2.10.0", &["ls-files", "--recurse-submodules"], (2, 11) },
    )]
    fn a_git_too_old_for_an_option_does_not_run_it(
        version: &str,
        arguments: &[&str],
        required: (u32, u32),
    ) {
        let directory = tempfile::tempdir().expect("temporary directory");
        let git = test_git();
        let runner = fake_git_runner(&git, directory.path(), version);

        let error = runner.run(arguments).expect_err("git is too old");

        assert!(
            matches!(&error, GitError::TooOld { required: r, found } if *r == required && found == version),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "This command needs git {}.{} or newer. Found git {version}.",
                required.0, required.1
            )
        );
        assert!(!directory.path().join("ran").exists());
    }

    /// GIVEN a git version, or an output of `git --version` that is not one
    /// WHEN commands run without the options this version rejects
    /// THEN they run, and the version is read only for a command with such an
    /// option.
    #[cfg(unix)]
    #[parameterized(
        old_without_option = { "1.8.3.1", &["rev-parse", "--git-dir"] },
        recent_enough = { "2.24.0", &["rev-list", "--end-of-options", "HEAD"] },
        unreadable = { "unknown", &["rev-list", "--end-of-options", "HEAD"] },
        path_named_like_option = { "1.8.3.1", &["diff", "--", "--end-of-options"] },
    )]
    fn a_command_that_git_supports_runs(version: &str, arguments: &[&str]) {
        let directory = tempfile::tempdir().expect("temporary directory");
        let git = test_git();
        let runner = fake_git_runner(&git, directory.path(), version);

        runner.run(arguments).expect("the command runs");

        let ran = std::fs::read_to_string(directory.path().join("ran")).expect("git ran");
        assert_eq!(ran.trim_end(), arguments.join(" "));
        let needs_version = arguments
            .iter()
            .take_while(|argument| **argument != "--")
            .any(|argument| *argument == "--end-of-options");
        assert_eq!(git.version.get().is_some(), needs_version);
    }
}
