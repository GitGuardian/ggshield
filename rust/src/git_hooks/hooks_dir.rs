//! The directory that a hook script is installed in.

use std::env::{current_dir, home_dir};
use std::path::{Component, Path, PathBuf};

use gg_fs::locations::{Dir, Locations};

use crate::git::{GitError, Repository, UserConfig};
use crate::git_hooks::GitHookError;

/// The git setting that names the hooks directory.
const HOOKS_PATH_KEY: &str = "core.hooksPath";

/// The hooks directory of a global install: the global `core.hooksPath`, with
/// `~` expanded, or else `git-hooks` in the data directory of ggshield, which
/// this function then sets as the global `core.hooksPath`.
pub fn configure_global_hooks_dir(user_config: &UserConfig) -> Result<PathBuf, GitHookError> {
    if let Some(hooks_path) = user_config.global_value(HOOKS_PATH_KEY)? {
        return Ok(expand_tilde(&hooks_path));
    }
    let hooks_dir = Locations::current().dir(Dir::Data)?.join("git-hooks");
    user_config.set_global_value(HOOKS_PATH_KEY, hooks_dir.as_os_str())?;
    Ok(hooks_dir)
}

/// The hooks directory of a local install: the `core.hooksPath` of the
/// repository config, with `~` expanded, or else `.git/hooks`. A relative path
/// is anchored at the root of the repository when the current directory is not
/// that root. For a Husky hooks directory, `.husky/_`, it returns the parent
/// directory.
pub fn local_hooks_dir(repository: &Repository) -> Result<PathBuf, GitHookError> {
    let mut hooks_dir = match repository.local_config_value(HOOKS_PATH_KEY)? {
        Some(hooks_path) => expand_tilde(&hooks_path),
        None => PathBuf::from(".git/hooks"),
    };
    if hooks_dir.is_relative()
        && let Ok(root) = repository.root()
        && !is_same_directory(&current_dir().map_err(GitError::CurrentDirectory)?, &root)
    {
        hooks_dir = root.join(hooks_dir);
    }
    if is_husky_hooks_path(&hooks_dir)
        && let Some(parent) = hooks_dir.parent()
    {
        return Ok(parent.to_path_buf());
    }
    Ok(hooks_dir)
}

/// Whether `path` is the hooks directory that Husky generates, `.husky/_`.
fn is_husky_hooks_path(path: &Path) -> bool {
    let mut components = path.components().rev();
    components.next() == Some(Component::Normal("_".as_ref()))
        && components.next() == Some(Component::Normal(".husky".as_ref()))
}

/// Returns `path` with a leading `~` replaced with `$HOME`, as git and Python's
/// `Path.expanduser` do. Other paths, `~user` included, are returned as they are.
// `Locations::expand_tilde` is not used, because it leaves a path outside the
// home, such as `~/../hooks`, unexpanded, where git and Python expand it.
fn expand_tilde(path: &str) -> PathBuf {
    let rest = match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => rest,
        _ => return PathBuf::from(path),
    };
    let Some(home) = home_dir() else {
        return PathBuf::from(path);
    };
    match rest.trim_start_matches(['/', '\\']) {
        "" => home,
        rest => home.join(rest),
    }
}

/// Whether `first` and `second` name the same directory, links resolved.
fn is_same_directory(first: &Path, second: &Path) -> bool {
    match (first.canonicalize(), second.canonicalize()) {
        (Ok(first), Ok(second)) => first == second,
        _ => first == second,
    }
}

#[cfg(test)]
mod tests {
    use std::env::set_current_dir;
    use std::ffi::OsString;
    use std::fs::create_dir;
    use std::process::Command;
    use std::time::Duration;

    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::git::{Git, GitOptions};
    use crate::utils::test_utils::exclusive;

    /// GIVEN a repository, with or without a relative `core.hooksPath`
    /// WHEN the local hooks directory is resolved from a subdirectory
    /// THEN the relative path is anchored at the root of the repository.
    #[parameterized(
        default = { None, ".git/hooks" },
        relative_hooks_path = { Some("myhooks"), "myhooks" },
    )]
    fn a_relative_hooks_dir_is_anchored_at_the_root(hooks_path: Option<&str>, expected: &str) {
        let repository_dir = tempdir().expect("a temporary directory");
        let root = repository_dir.path().canonicalize().expect("the root");
        let git_in_root = |arguments: &[&str]| {
            let status = Command::new("git")
                .args(arguments)
                .current_dir(&root)
                .status()
                .expect("git runs");
            assert!(status.success(), "git {arguments:?}");
        };
        git_in_root(&["init", "-q"]);
        if let Some(hooks_path) = hooks_path {
            git_in_root(&["config", "core.hooksPath", hooks_path]);
        }
        let subdirectory = root.join("sub");
        create_dir(&subdirectory).expect("the subdirectory");
        let git = Git::new(GitOptions {
            timeout: Duration::from_secs(30),
            global_config: OsString::new(),
        });

        let _guard = exclusive();
        let previous = current_dir().expect("the current directory");
        set_current_dir(&subdirectory).expect("enter the subdirectory");
        let hooks_dir = git
            .current_repository()
            .map_err(GitHookError::from)
            .and_then(|repository| local_hooks_dir(&repository));
        set_current_dir(previous).expect("leave the subdirectory");

        // The root as git spells it: `canonicalize` gives a verbatim `\\?\`
        // path on Windows, which git does not.
        let toplevel = Command::new("git")
            .args(["rev-parse", "--show-toplevel"])
            .current_dir(&root)
            .output()
            .expect("git runs");
        let toplevel = PathBuf::from(String::from_utf8_lossy(&toplevel.stdout).trim());
        assert_eq!(
            hooks_dir.expect("the hooks directory"),
            toplevel.join(expected)
        );
    }
}
