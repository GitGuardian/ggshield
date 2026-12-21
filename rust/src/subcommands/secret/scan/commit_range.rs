//! The commits of a git repository, as the input of a secret scan, and what the
//! scans of git content share.

use std::io::{self, ErrorKind, Read, stdin};
use std::mem::take;

use gg_fs::has_binary_extension;
use serde::Serialize;
use tracing::debug;

use crate::config::{Setting, Sources};
use crate::error::{Cause, Error};
use crate::git::{
    FilePatch, GitError, MAX_FILES_PER_GIT_COMMAND, PatchEntry, PatchFileInfo, Repository,
    parse_patch, simplify_remote_url,
};
use crate::scan_pipeline::{
    Exclusions, InputItem, Origin, ReportScan, ScanInput, Scannable, SkipReason, Skipped, SubScan,
};

/// The SHA that git hooks give in place of a commit that does not exist, such as
/// the remote commit of a new branch.
pub const EMPTY_SHA: &str = "0000000000000000000000000000000000000000";

/// The SHA of the empty tree.
pub const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Returns the fields of the first line of stdin, where git writes the refs of a
/// push for a hook, split at whitespace, or `None` without input. Bytes that are
/// not UTF-8, which git allows in a ref name, are replaced. Fails if the line has
/// fewer than `count` fields, with `format`, which says what the line must hold, as
/// the context of the error.
pub fn hook_input_fields(count: usize, format: &str) -> Result<Option<Vec<String>>, Error> {
    let mut input = Vec::new();
    stdin()
        .read_to_end(&mut input)
        .map_err(|error| Error::from(Cause::Input(error)))?;
    first_line_fields(&input, count, format)
}

/// Returns the fields of the first line of `input`, as `hook_input_fields` does.
fn first_line_fields(
    input: &[u8],
    count: usize,
    format: &str,
) -> Result<Option<Vec<String>>, Error> {
    let input = String::from_utf8_lossy(input);
    debug!(%input, "hook input");
    let Some(line) = input.trim().lines().next() else {
        return Ok(None);
    };
    let fields: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    if fields.len() < count {
        let message = format!(
            "not enough values to unpack (expected {count}, got {})",
            fields.len()
        );
        return Err(invalid_hook_input(message).context(format));
    }
    Ok(Some(fields))
}

/// Returns the error for input from git that a hook cannot read, with `message`
/// as its detail.
pub fn invalid_hook_input(message: String) -> Error {
    Cause::Input(io::Error::new(ErrorKind::InvalidData, message)).into()
}

/// Returns the commits of `range`, oldest first: at most the newest `max_count`
/// commits, unless the range starts with a commit without parent.
///
/// `range` holds revisions separated by spaces, such as `A...B` or
/// `<EMPTY_TREE> B`. For `A~1...B` where `A` has no parent, returns `A` and the
/// commits of `A...B`. Any other failure of git to list the commits returns an
/// empty list. Fails if git cannot run.
pub fn commit_list(
    repository: &Repository<'_>,
    range: &str,
    max_count: Option<usize>,
) -> Result<Vec<String>, Error> {
    let revisions: Vec<&str> = range.split_whitespace().collect();
    match repository.commits(&revisions, max_count) {
        Ok(commits) => Ok(commits),
        Err(GitError::BadRevision(_)) => {
            let Some((start, rest)) = range.split_once("~1").filter(|_| range.contains("~1.."))
            else {
                return Ok(Vec::new());
            };
            let has_parent = repository.has_reference(&format!("{start}~1^{{commit}}"))?;
            if has_parent || !repository.has_reference(&format!("{start}^{{commit}}"))? {
                return Ok(Vec::new());
            }
            let mut commits = vec![start.to_string()];
            commits.extend(commit_list(repository, &format!("{start}{rest}"), None)?);
            Ok(commits)
        }
        Err(GitError::Failed { .. }) => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

/// Returns the input items of a patch of `revision` that git printed: one
/// scannable per file with changes as text, and a skipped item per binary file.
/// Files that match `exclusions` have none. The items belong to `scan` and are
/// named `commit://<revision>/<path>`. The mode of a file is the one of its entry
/// in `files`, if it has one. The pre-commit input uses it with the revision
/// `staged`.
pub fn patch_items(
    output: &str,
    revision: &str,
    exclusions: &Exclusions,
    scan: &ReportScan,
    files: &[PatchFileInfo],
) -> Result<Vec<InputItem>, Error> {
    let entries = parse_patch(output, |path| exclusions.is_excluded(path)).map_err(|source| {
        GitError::InvalidPatch {
            revision: revision.to_string(),
            source,
        }
    })?;
    let origin = |path: &str| Origin {
        name: format!("commit://{revision}/{path}"),
        path: Some(path.to_string()),
        scan: scan.clone(),
        mode: files
            .iter()
            .find(|file| file.path == path)
            .map(|file| file.mode),
    };
    let items = entries.into_iter().map(|entry| match entry {
        PatchEntry::File(FilePatch { path, content }) => {
            InputItem::Scannable(Scannable::patch(origin(&path), content))
        }
        PatchEntry::Binary(path) => {
            let path = path.unwrap_or_default();
            InputItem::Skipped(Skipped {
                origin: origin(&path),
                reason: SkipReason::Binary {
                    known_format: has_binary_extension(&path),
                },
            })
        }
    });
    Ok(items.collect())
}

/// The commits that a scan reads, each read from git when the scan reaches it.
/// The files of a commit are named `commit://<sha>/<path>`.
pub struct CommitRange<'command> {
    repository: &'command Repository<'command>,
    exclusions: &'command Exclusions,
    /// The SHAs of the commits, oldest first.
    commits: Vec<String>,
    /// The number of files that one `git show` reads at most.
    max_docs_per_commit: usize,
    metadata: RepositoryMetadata,
}

/// What a scan of git content reports: the scan mode and where the content comes
/// from.
#[derive(Clone, Serialize)]
pub struct RepositoryMetadata {
    /// The scan mode, such as `pre_commit`.
    #[serde(rename = "mode")]
    mode: &'static str,
    #[serde(rename = "GGShield-Repository-URL")]
    repository_url: Option<String>,
    #[serde(rename = "GGShield-Machine-Hostname")]
    machine_hostname: Option<String>,
    /// The CI that runs the scan, such as `GITLAB`.
    #[serde(rename = "GGShield-Ci-Mode")]
    ci_mode: Option<&'static str>,
}

impl RepositoryMetadata {
    /// Returns the metadata of a scan in `mode` of content of `repository`, with
    /// its repository URL as `sources` give it and `machine_hostname`.
    pub fn new(
        mode: &'static str,
        repository: &Repository<'_>,
        machine_hostname: Option<String>,
        sources: &Sources,
    ) -> Result<Self, Error> {
        Ok(Self {
            mode,
            repository_url: repository_url(repository, sources)?,
            machine_hostname,
            ci_mode: None,
        })
    }
}

/// Returns the remote URL of `repository` without its scheme, credentials, port
/// and `.git` suffix. Without a remote, or if `git remote` fails, the URL of
/// `GITGUARDIAN_GIT_REMOTE_FALLBACK_URL`, if it is set.
///
/// `None` is a repository without a URL. The error is a git failure other than a
/// failed command, such as a timeout.
fn repository_url(repository: &Repository, sources: &Sources) -> Result<Option<String>, Error> {
    let remote_url = match repository.remote_url() {
        Ok(url) => url,
        Err(GitError::Failed { .. } | GitError::Io(_)) => None,
        Err(error) => return Err(error.into()),
    };
    if let Some(url) = remote_url {
        return Ok(Some(simplify_remote_url(&url)));
    }
    let fallback_url = sources
        .setting::<String, _>(Setting::new().variable("GITGUARDIAN_GIT_REMOTE_FALLBACK_URL"))?;
    Ok(fallback_url
        .value()
        .filter(|url| !url.is_empty())
        .map(|url| simplify_remote_url(url)))
}

impl<'command> CommitRange<'command> {
    /// Returns the input of `commits` in `repository`, without the files that
    /// match `exclusions`. The scan requests send `mode`, `machine_hostname` and
    /// the repository URL of `sources`. One git command reads at most
    /// `max_docs_per_commit` files of a commit. With 0, no file is read.
    pub fn new(
        repository: &'command Repository<'command>,
        exclusions: &'command Exclusions,
        commits: Vec<String>,
        max_docs_per_commit: usize,
        mode: &'static str,
        machine_hostname: Option<String>,
        sources: &Sources,
    ) -> Result<Self, Error> {
        let metadata = RepositoryMetadata::new(mode, repository, machine_hostname, sources)?;
        Ok(Self::from_metadata(
            repository,
            exclusions,
            commits,
            max_docs_per_commit,
            metadata,
        ))
    }

    /// Returns the input of `commits` in `repository`, as `new` does, with
    /// `metadata` in the scan requests. It serves a scan that runs where `Sources`
    /// are not available.
    pub fn from_metadata(
        repository: &'command Repository<'command>,
        exclusions: &'command Exclusions,
        commits: Vec<String>,
        max_docs_per_commit: usize,
        metadata: RepositoryMetadata,
    ) -> Self {
        Self {
            repository,
            exclusions,
            commits,
            max_docs_per_commit,
            metadata,
        }
    }

    /// Returns the input with `ci_mode`, the CI that runs the scan, in the scan
    /// requests.
    pub fn with_ci_mode(mut self, ci_mode: &'static str) -> Self {
        self.metadata.ci_mode = Some(ci_mode);
        self
    }

    /// Returns the sub-scan of `commit`, then the items of its files.
    fn commit_items(&self, commit: &str) -> Result<Vec<InputItem>, Error> {
        let information = self.repository.commit_information(commit)?;
        let scan = ReportScan::SubScan(commit.to_string());
        let mut items = vec![InputItem::SubScan(SubScan {
            id: commit.to_string(),
            author: Some(information.author),
        })];
        if self.max_docs_per_commit == 0 {
            return Ok(items);
        }
        let batches = information
            .files
            .chunks(self.max_docs_per_commit)
            .flat_map(git_command_batches);
        for files in batches {
            let output = self.repository.commit_patch(commit, files)?;
            items.extend(patch_items(&output, commit, self.exclusions, &scan, files)?);
        }
        Ok(items)
    }
}

/// Splits `files` so that one git command gets at most
/// `MAX_FILES_PER_GIT_COMMAND` paths, the path before a rename or a copy included.
fn git_command_batches(files: &[PatchFileInfo]) -> Vec<&[PatchFileInfo]> {
    let mut batches = Vec::new();
    let mut start = 0;
    let mut paths = 0;
    for (index, file) in files.iter().enumerate() {
        let file_paths = 1 + usize::from(file.old_path.is_some());
        if paths + file_paths > MAX_FILES_PER_GIT_COMMAND {
            batches.push(&files[start..index]);
            start = index;
            paths = 0;
        }
        paths += file_paths;
    }
    if start < files.len() {
        batches.push(&files[start..]);
    }
    batches
}

impl ScanInput for CommitRange<'_> {
    type Metadata = RepositoryMetadata;

    const SCAN_TYPE: &'static str = "commit-range";

    fn metadata(&self) -> Self::Metadata {
        self.metadata.clone()
    }

    /// One step per commit.
    fn total(&self) -> Option<usize> {
        Some(self.commits.len())
    }

    /// For each commit, the commit as a sub-scan with its author and date, then
    /// its files. A commit is read when the scan reaches it.
    fn scannables(mut self) -> impl Iterator<Item = Result<InputItem, Error>> {
        take(&mut self.commits).into_iter().flat_map(move |commit| {
            match self.commit_items(&commit) {
                Ok(items) => items.into_iter().map(Ok).collect::<Vec<_>>(),
                Err(error) => vec![Err(error)],
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::FileMode;

    /// GIVEN the stdin of a hook whose ref name is not UTF-8
    /// WHEN its fields are read
    /// THEN the commits are returned.
    #[test]
    fn a_ref_name_that_is_not_utf8_is_read() {
        let input = b"0000000000000000000000000000000000000000 059f25fb refs/heads/caf\xe9\n";

        let fields = first_line_fields(input, 3, "format").expect("fields");

        let fields = fields.expect("a line");
        assert_eq!(fields[0], "0000000000000000000000000000000000000000");
        assert_eq!(fields[1], "059f25fb");
    }

    /// GIVEN an empty stdin
    /// WHEN its fields are read
    /// THEN there is no line.
    #[test]
    fn an_empty_input_has_no_line() {
        assert!(
            first_line_fields(b"  \n", 3, "format")
                .expect("fields")
                .is_none()
        );
    }

    /// GIVEN the files of a commit, one of them renamed, with one path more than
    /// one git command takes
    /// WHEN they are split for git
    /// THEN the renamed file counts for two paths and starts the second batch.
    #[test]
    fn a_renamed_file_counts_its_old_path() {
        let file = |index: usize, old_path: Option<&str>| PatchFileInfo {
            path: format!("file{index}"),
            old_path: old_path.map(str::to_string),
            mode: FileMode::Modify,
        };
        let mut files: Vec<PatchFileInfo> = (0..MAX_FILES_PER_GIT_COMMAND - 1)
            .map(|index| file(index, None))
            .collect();
        files.push(file(MAX_FILES_PER_GIT_COMMAND, Some("old")));

        let batches = git_command_batches(&files);

        let sizes: Vec<usize> = batches.iter().map(|batch| batch.len()).collect();
        assert_eq!(sizes, [MAX_FILES_PER_GIT_COMMAND - 1, 1]);
    }
}
