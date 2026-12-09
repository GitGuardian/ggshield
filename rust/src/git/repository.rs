//! The git executable, and the repositories that it reads.

use std::collections::HashMap;
use std::env::{current_dir, join_paths, split_paths, var_os};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::LazyLock;
use std::thread::{JoinHandle, spawn};
use std::time::Duration;

use regex::Regex;
use tracing::debug;
use wait_timeout::ChildExt;
use which::{which, which_in};

use crate::config::{Setting, Sources};
use crate::error::{Cause, Error};
use crate::git::PatchParseError;

/// The largest number of paths that one git command receives.
pub const MAX_FILES_PER_GIT_COMMAND: usize = 100;

/// The seconds a git command may run when `GG_GIT_TIMEOUT` does not set them.
const DEFAULT_TIMEOUT_SECONDS: u64 = 45;

/// The largest timeout, in seconds, whose nanoseconds fit in an `i64`.
const MAX_TIMEOUT_SECONDS: i64 = i64::MAX / 1_000_000_000;

/// The git of the Xcode Command Line Tools, on macOS.
const MACOS_COMMAND_LINE_TOOLS_GIT: &str = "/Library/Developer/CommandLineTools/usr/bin/git";

/// The parts of a remote URL that the repository URL leaves out, and what replaces
/// them, in the order they apply.
static REMOTE_URL_SIMPLIFICATIONS: LazyLock<[(Regex, &str); 6]> = LazyLock::new(|| {
    [
        (r"https?://", ""),
        (r".+@", ""),
        (r":\d*/", "/"),
        (r"\.git$", ""),
        (r"/_git/", "/"),
        (":", "/"),
    ]
    .map(|(pattern, replacement)| {
        (
            Regex::new(pattern).expect("valid remote URL pattern"),
            replacement,
        )
    })
});

/// A line of `git remote -v` that gives the fetch URL of a remote.
static REMOTE_FETCH_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*)\t(.*) \(fetch\)$").expect("valid remote line pattern"));

/// The options and environment every git command runs with.
///
/// Every command runs with `core.quotePath=false` and `safe.directory=*`, with
/// messages in English, and without the global and system git config. The
/// global config is replaced with the file of `GG_GIT_CONFIG`, if it is set.
#[derive(Debug)]
pub struct Git {
    timeout: Duration,
    global_config: OsString,
    /// The repository URL of `GITGUARDIAN_GIT_REMOTE_FALLBACK_URL`, for a
    /// repository without a remote.
    remote_fallback_url: Option<String>,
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
    #[error("Command \"{0}\" timed out")]
    TimedOut(String),
    #[error("Unexpected output of command '{0}'")]
    UnexpectedOutput(String),
    /// The patch of the staged changes could not be parsed.
    #[error("Could not parse patch (sha: staged): {0}")]
    InvalidStagedPatch(#[source] PatchParseError),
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
    git: &'git Git,
    executable: PathBuf,
    directory: PathBuf,
}

impl Git {
    /// Reads `GG_GIT_TIMEOUT` (seconds, default 45), `GG_GIT_CONFIG` and
    /// `GITGUARDIAN_GIT_REMOTE_FALLBACK_URL`.
    ///
    /// Fails with `Cause::InvalidGitTimeout` if the timeout is not an integer from
    /// 1 to `MAX_TIMEOUT_SECONDS`.
    pub fn from_sources(sources: &Sources) -> Result<Self, Error> {
        let timeout = sources.setting::<String, _>(Setting::new().variable("GG_GIT_TIMEOUT"))?;
        let timeout = match timeout.value() {
            None => DEFAULT_TIMEOUT_SECONDS,
            Some(text) => match text.parse::<i64>() {
                Ok(seconds @ 1..=MAX_TIMEOUT_SECONDS) => seconds.unsigned_abs(),
                _ => {
                    return Err(Cause::InvalidGitTimeout {
                        text: text.clone(),
                        max: MAX_TIMEOUT_SECONDS,
                    }
                    .into());
                }
            },
        };
        let global_config =
            sources.setting::<String, _>(Setting::new().variable("GG_GIT_CONFIG"))?;
        let remote_fallback_url = sources
            .setting::<String, _>(Setting::new().variable("GITGUARDIAN_GIT_REMOTE_FALLBACK_URL"))?;
        Ok(Self {
            timeout: Duration::from_secs(timeout),
            global_config: global_config.value().cloned().unwrap_or_default().into(),
            remote_fallback_url: remote_fallback_url
                .value()
                .filter(|url| !url.is_empty())
                .map(|url| simplify_git_url(url)),
        })
    }

    /// The repository whose working tree or git directory contains `directory`.
    /// Git commands of the repository run in `directory`.
    ///
    /// Finds git on the PATH first. If the git found is the macOS Command Line
    /// Tools stub and the tools are not installed, the next git on the PATH is
    /// used. Fails if no git is found, or if the git found is in the current
    /// directory and the current directory is not on the PATH.
    pub fn repository(&self, directory: &Path) -> Result<Repository<'_>, GitError> {
        let executable = look_up_git()?;
        debug!(executable = %executable.display(), "found git");
        let repository = Repository {
            git: self,
            executable,
            directory: directory.to_path_buf(),
        };
        match repository.run(["rev-parse", "--git-dir"]) {
            Ok(_) => Ok(repository),
            Err(GitError::Failed { .. }) => Err(GitError::NotARepository),
            Err(error) => Err(error),
        }
    }
}

impl Repository<'_> {
    /// Whether `reference` names an object, such as `MERGE_HEAD` during a merge.
    pub fn has_reference(&self, reference: &str) -> Result<bool, GitError> {
        match self.run(["rev-parse", "--verify", "-q", reference]) {
            Ok(_) => Ok(true),
            Err(GitError::Failed { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The paths of the staged changes, relative to the root of the working
    /// tree.
    pub fn staged_paths(&self) -> Result<Vec<String>, GitError> {
        let output = self.run(["diff", "--name-only", "--staged", "-z"])?;
        Ok(nul_terminated(&output).map(str::to_string).collect())
    }

    /// The SHA of each of `paths` in `tree`. A path that `tree` does not hold
    /// has no entry.
    ///
    /// The paths are read from the output of git as whitespace-separated
    /// fields, so a path loses its leading whitespace. For the index, the paths
    /// are passed without `--`, so a path that starts with `-` is read as an
    /// option.
    pub fn file_shas(
        &self,
        tree: Tree<'_>,
        paths: &[String],
    ) -> Result<HashMap<String, String>, GitError> {
        let mut shas = HashMap::new();
        for batch in paths.chunks(MAX_FILES_PER_GIT_COMMAND) {
            let (mut arguments, sha_field) = match tree {
                Tree::Index => (vec!["ls-files", "--stage", "-z"], 1),
                Tree::Commit(reference) => {
                    (vec!["ls-tree", "-z", "--end-of-options", reference], 2)
                }
            };
            arguments.extend(batch.iter().map(String::as_str));
            let output = self.run(&arguments)?;
            for line in nul_terminated(&output) {
                let fields = split_fields(line, 3);
                let [_, _, _, path] = fields[..] else {
                    return Err(GitError::UnexpectedOutput(arguments.join(" ")));
                };
                shas.insert(path.to_string(), fields[sha_field].to_string());
            }
        }
        Ok(shas)
    }

    /// The patch of the staged changes, in the format that `parse_patch`
    /// reads. With `paths`, the patch covers these paths only. Without paths, it
    /// covers all the staged changes, as `git diff` does. The paths are passed
    /// without `--`. `paths` holds at most `MAX_FILES_PER_GIT_COMMAND` paths. The
    /// caller splits longer lists. As for every git command, the whitespace at the
    /// end of the output is removed, so the last line of the patch loses its
    /// trailing whitespace.
    pub fn staged_patch(&self, paths: &[String]) -> Result<String, GitError> {
        let mut arguments = vec!["diff", "--staged", "--raw", "-z", "--patch"];
        arguments.extend(paths.iter().map(String::as_str));
        self.run(&arguments)
    }

    /// The fetch URL of the `origin` remote, or else of the last remote, without
    /// its scheme, credentials, port and `.git` suffix. Without a remote, or if
    /// git fails, the URL of `GITGUARDIAN_GIT_REMOTE_FALLBACK_URL`, if it is set.
    ///
    /// `None` is a repository without a URL. The error is a git failure other
    /// than a failed command, such as a timeout.
    pub fn repository_url(&self) -> Result<Option<String>, GitError> {
        let output = match self.run(["remote", "-v"]) {
            Ok(output) => output,
            Err(GitError::Failed { .. } | GitError::Io(_)) => {
                return Ok(self.git.remote_fallback_url.clone());
            }
            Err(error) => return Err(error),
        };
        let mut url = None;
        for line in output.lines() {
            if let Some(captures) = REMOTE_FETCH_LINE.captures(line) {
                url = Some(captures[2].to_string());
                if &captures[1] == "origin" {
                    break;
                }
            }
        }
        Ok(url
            .filter(|url| !url.is_empty())
            .map(|url| simplify_git_url(&url))
            .or_else(|| self.git.remote_fallback_url.clone()))
    }

    /// Runs git with `arguments` in the directory of the repository and returns
    /// its output, without the trailing whitespace. Bytes that are not UTF-8 are
    /// left out.
    fn run<I, S>(&self, arguments: I) -> Result<String, GitError>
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
        debug!(command = %command_line, timeout = ?self.git.timeout, "running git");

        let mut command = Command::new(&self.executable);
        command.args(["-c", "core.quotePath=false", "-c", "safe.directory=*"]);
        if cfg!(windows) {
            command.args(["-c", "core.longpaths=true"]);
        }
        command
            .args(&arguments)
            .current_dir(&self.directory)
            .env("LANG", "C")
            .env("GIT_CONFIG_GLOBAL", &self.git.global_config)
            .env("GIT_CONFIG_SYSTEM", "")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(GitError::Io)?;
        let stdout = read_in_background(child.stdout.take());
        let stderr = read_in_background(child.stderr.take());
        // Checked before the output is joined: a program that git started can
        // keep the pipes open after git is killed.
        let status = wait(child, self.git.timeout).map_err(|error| match error.kind() {
            ErrorKind::TimedOut => GitError::TimedOut(command_line.clone()),
            _ => GitError::Io(error),
        })?;
        let stdout = decode(&stdout.join().unwrap_or_default());
        let stderr = decode(&stderr.join().unwrap_or_default());
        if !stderr.is_empty() {
            debug!(command = %command_line, %stderr, "git wrote to stderr");
        }
        if !status.success() {
            if stderr.contains("detected dubious ownership in repository") {
                return Err(GitError::DubiousOwnership);
            }
            return Err(GitError::Failed {
                command: command_line,
                status: status.code().unwrap_or(-1),
            });
        }
        Ok(stdout.trim_end().to_string())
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

/// Returns the items of `output` that each end with a NUL byte. Text after the
/// last NUL byte is left out.
fn nul_terminated(output: &str) -> impl Iterator<Item = &str> {
    let mut items: Vec<&str> = output.split('\0').collect();
    items.pop();
    items.into_iter()
}

/// Splits `line` at runs of whitespace, at most `splits` times. The last field
/// keeps its trailing whitespace and loses its leading whitespace.
fn split_fields(line: &str, splits: usize) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut rest = line.trim_start();
    while !rest.is_empty() {
        if fields.len() == splits {
            fields.push(rest);
            break;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        fields.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    fields
}

/// Returns `url` without its scheme, credentials, port and `.git` suffix, with
/// `/` in place of `:`.
fn simplify_git_url(url: &str) -> String {
    REMOTE_URL_SIMPLIFICATIONS
        .iter()
        .fold(url.to_string(), |url, (pattern, replacement)| {
            pattern.replace_all(&url, *replacement).into_owned()
        })
}

/// Returns the git executable of the PATH.
fn look_up_git() -> Result<PathBuf, GitError> {
    let path = var_os("PATH").unwrap_or_default();
    let mut found = which("git").ok();
    if let Some(stub) = found
        .as_ref()
        .filter(|git| is_macos_command_line_tools_stub(git))
    {
        let stub_directory = absolute(stub).parent().map(Path::to_path_buf);
        let entries: Vec<PathBuf> = split_paths(&path)
            .filter(|entry| {
                !entry.as_os_str().is_empty() && Some(absolute(entry)) != stub_directory
            })
            .collect();
        found = match entries.is_empty() {
            true => None,
            false => join_paths(entries)
                .ok()
                .and_then(|other| which_in("git", Some(other), absolute(Path::new("."))).ok()),
        };
        if found.is_none() {
            return Err(GitError::NotFound(
                "git is the Xcode Command Line Tools stub and the tools are not installed",
            ));
        }
    }
    let git = absolute(&found.ok_or(GitError::NotFound(
        "unable to find git executable in PATH/PATHEXT",
    ))?);
    let current_directory = current_dir().map_err(GitError::CurrentDirectory)?;
    let on_path = split_paths(&path).any(|entry| absolute(&entry) == current_directory);
    if git.parent() == Some(current_directory.as_path()) && !on_path {
        return Err(GitError::NotFound(
            "rejecting git executable in CWD not in PATH",
        ));
    }
    Ok(git)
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
    let mut header = Vec::new();
    match File::open(git).and_then(|file| file.take(256 * 1024).read_to_end(&mut header)) {
        Ok(_) => header
            .windows(b"libxcselect".len())
            .any(|window| window == b"libxcselect"),
        Err(_) => false,
    }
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

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN a line of `git ls-files --stage -z`
    /// WHEN it is split into four fields
    /// THEN the path loses its leading whitespace and keeps its trailing one.
    #[parameterized(
        plain = { "100644 abc 0\tconfig.env", &["100644", "abc", "0", "config.env"] },
        spaces_in_name = { "100644 abc 0\ta b.env", &["100644", "abc", "0", "a b.env"] },
        leading_space = { "100644 abc 0\t lead.env ", &["100644", "abc", "0", "lead.env "] },
    )]
    fn a_line_is_split_into_fields(line: &str, expected: &[&str]) {
        assert_eq!(split_fields(line, 3), expected);
    }

    /// GIVEN a remote URL
    /// WHEN it is simplified
    /// THEN its scheme, credentials, port and `.git` suffix are left out.
    #[parameterized(
        https = { "https://user:pass@gitlab.example.com:84/group/repo.git", "gitlab.example.com/group/repo" },
        ssh = { "git@github.com:example-org/example-repo.git", "github.com/example-org/example-repo" },
        azure = { "https://dev.azure.com/org/project/_git/repo", "dev.azure.com/org/project/repo" },
    )]
    fn simplify_git_url_keeps_host_and_path(url: &str, expected: &str) {
        assert_eq!(simplify_git_url(url), expected);
    }
}
