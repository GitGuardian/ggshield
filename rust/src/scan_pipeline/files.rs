//! The files on disk that a secret scan reads.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;

use gg_fs::{WalkControl, WalkOptions, has_binary_extension, walk_parallel};
use tracing::debug;

use crate::error::{Cause, Error};
use crate::git::{Git, GitError};
use crate::scan_pipeline::{Exclusions, Origin, ReportScan, Scannable};
use crate::ui::Ui;

/// Which files are listed.
pub enum ListFilesMode<'git> {
    /// All files.
    All,
    /// In a git repository, the files that git does not ignore. All files elsewhere.
    AllButGitignored(&'git Git),
}

/// Files to scan, each read when the scan reaches it.
pub struct Files {
    /// The files to scan, sorted, each once.
    pub paths: Vec<PathBuf>,
    /// The files left out because their extension is the one of a binary format.
    pub binary_paths: Vec<PathBuf>,
}

/// The files that git does not ignore below each directory asked about, or `None` for
/// a directory outside a repository.
type UnignoredFiles = HashMap<PathBuf, Option<HashSet<PathBuf>>>;

impl Files {
    /// Lists the files of `paths` and the files below its directories, as `mode`
    /// selects them. The files below a directory that match `exclusions`, tested
    /// relative to `root`, a canonical path, are left out. The files given in `paths`
    /// are not tested against `exclusions`. Symbolic links to directories are not
    /// followed. What is neither a file nor a directory, and directories that cannot
    /// be read, are left out.
    pub fn from_paths(
        paths: &[PathBuf],
        exclusions: &Exclusions,
        root: &Path,
        mode: &ListFilesMode<'_>,
    ) -> Result<Self, Error> {
        let mut files = BTreeSet::new();
        let mut unignored = UnignoredFiles::default();
        for path in paths {
            if path.is_file() {
                if !mode.ignores(path, &mut unignored)? {
                    files.insert(path.clone());
                }
            } else if path.is_dir() {
                let below = mode.files_below(path)?;
                files.extend(
                    below
                        .into_iter()
                        .filter(|file| !exclusions.is_path_excluded(file, root)),
                );
            }
        }
        let (binary_paths, paths) = files
            .into_iter()
            .partition(|path: &PathBuf| is_binary(path));
        Ok(Self {
            paths,
            binary_paths,
        })
    }

    /// Fails if there are files to scan and none of them can be opened, with the
    /// error of the first one.
    pub fn check_any_readable(&self) -> Result<(), Error> {
        let mut first_failure = None;
        for path in &self.paths {
            match File::open(path) {
                Ok(_) => return Ok(()),
                Err(error) => first_failure = first_failure.or(Some((path, error))),
            }
        }
        match first_failure {
            Some((path, error)) => {
                Err(Error::from(Cause::Input(error)).context(path.display().to_string()))
            }
            None => Ok(()),
        }
    }

    /// Prints the files to scan and the files left out as binary, with `-v`.
    pub fn print(&self, ui: &Ui) {
        if !self.binary_paths.is_empty() {
            print_paths("Ignored binary files", &self.binary_paths, ui);
        }
        print_paths("Files to scan", &self.paths, ui);
    }

    /// Returns a scannable per file of `paths`, named after its path.
    pub fn scannables(self) -> impl Iterator<Item = Scannable> {
        self.paths.into_iter().map(|path| {
            let origin = Origin {
                name: path.display().to_string(),
                path: None,
                on_disk: true,
                scan: ReportScan::Command,
                mode: None,
            };
            Scannable::file(origin, path)
        })
    }
}

impl ListFilesMode<'_> {
    /// Whether the mode leaves out the file at `path`. The files of its directory are
    /// kept in `unignored`.
    fn ignores(&self, path: &Path, unignored: &mut UnignoredFiles) -> Result<bool, Error> {
        let (Self::AllButGitignored(git), Some(directory)) = (self, path.parent()) else {
            return Ok(false);
        };
        if !unignored.contains_key(directory) {
            let files = match unignored_files(git, directory) {
                Ok(files) => Some(files.into_iter().collect()),
                Err(GitError::NotARepository) => None,
                Err(error) => return Err(error.into()),
            };
            unignored.insert(directory.to_path_buf(), files);
        }
        let files = unignored.get(directory).and_then(Option::as_ref);
        Ok(files.is_some_and(|files| !files.contains(path)))
    }

    /// Returns the files at any depth below `directory`.
    fn files_below(&self, directory: &Path) -> Result<Vec<PathBuf>, Error> {
        let Self::AllButGitignored(git) = self else {
            return all_files(directory);
        };
        match unignored_files(git, directory) {
            Ok(files) => Ok(files.into_iter().filter(|file| file.is_file()).collect()),
            Err(GitError::NotARepository) => all_files(directory),
            Err(error) => Err(error.into()),
        }
    }
}

/// Returns the files that git does not ignore below `directory`.
fn unignored_files(git: &Git, directory: &Path) -> Result<Vec<PathBuf>, GitError> {
    git.repository(directory)?.unignored_files()
}

/// Whether the extension of `path` is the one of a binary format, in lower case.
fn is_binary(path: &Path) -> bool {
    // As in Python, a file such as `IMG.PNG` is scanned.
    has_binary_extension(path)
        && path
            .extension()
            .is_some_and(|extension| extension.to_ascii_lowercase() == extension)
}

/// Prints `paths` under `heading`, with `-v`.
fn print_paths(heading: &str, paths: &[PathBuf], ui: &Ui) {
    ui.verbose(format_args!("{heading}\n{}", "-".repeat(heading.len())));
    for path in paths {
        ui.verbose(format_args!("- {}", path.display()));
    }
}

/// Returns the files at any depth below `directory`, symbolic links to files
/// included.
fn all_files(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let options = WalkOptions {
        respect_gitignore: false,
        skip_special: false,
        ..WalkOptions::default()
    };
    let (sender, receiver) = channel();
    walk_parallel(directory, &options, || {
        let sender = sender.clone();
        move |entry| match sender.send(entry) {
            Ok(()) => WalkControl::Continue,
            Err(_) => WalkControl::Quit,
        }
    })?;
    drop(sender);
    let mut files = Vec::new();
    for entry in receiver {
        match entry {
            // `is_file` follows a symbolic link.
            Ok(entry) if entry.path.is_file() => files.push(entry.path),
            Ok(_) => {}
            Err(error) => debug!(%error, "cannot list a directory"),
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs::{create_dir_all, write};
    use std::process::Command;
    use std::slice::from_ref;
    use std::time::Duration;

    use gg_fs::paths::canonicalize;
    use tempfile::tempdir;

    use super::*;
    use crate::git::GitOptions;

    fn git_in(directory: &Path, arguments: &[&str]) {
        let status = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "protocol.file.allow=always"])
            .args(arguments)
            .current_dir(directory)
            // The hooks and settings of the person who runs the tests do not apply.
            .env("GIT_CONFIG_GLOBAL", "")
            .output()
            .expect("run git")
            .status;
        assert!(status.success(), "git {arguments:?}");
    }

    /// GIVEN a repository with a tracked file whose name git quotes, an ignored file,
    /// and a submodule with a tracked, an untracked and an ignored file
    /// WHEN its files are listed without those that git ignores
    /// THEN the ignored files are left out, in the submodule too.
    #[test]
    fn ignored_files_are_left_out_in_submodules_too() {
        let directory = tempdir().expect("tempdir");
        let directory = canonicalize(directory.path()).expect("canonical path");
        let library = directory.join("library");
        let project = directory.join("project");
        for repository in [&library, &project] {
            create_dir_all(repository).expect("create the repository");
            git_in(repository, &["init"]);
            write(repository.join(".gitignore"), "ignored.txt\n").expect("write");
            write(repository.join("clé.txt"), "a").expect("write");
            git_in(repository, &["add", "."]);
            git_in(repository, &["commit", "-m", "first"]);
        }
        let url = library.display().to_string();
        git_in(&project, &["submodule", "add", &url, "a library"]);
        let submodule = project.join("a library");
        for repository in [&project, &submodule] {
            write(repository.join("ignored.txt"), "a").expect("write");
            write(repository.join("untracked.txt"), "a").expect("write");
        }
        let git = Git::new(GitOptions {
            timeout: Duration::from_secs(10),
            global_config: OsString::new(),
        });
        let exclusions = Exclusions::new([".gitmodules"]).expect("valid pattern");

        let files = Files::from_paths(
            from_ref(&project),
            &exclusions,
            &project,
            &ListFilesMode::AllButGitignored(&git),
        )
        .expect("files");

        let expected = [
            ".gitignore",
            "a library/.gitignore",
            "a library/clé.txt",
            "a library/untracked.txt",
            "clé.txt",
            "untracked.txt",
        ]
        .map(|path| project.join(path));
        assert_eq!(files.paths, expected);
    }
}
