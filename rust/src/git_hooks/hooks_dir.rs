//! The directory that a hook script is installed in.

use std::env::{current_dir, home_dir};
use std::path::{Component, Path, PathBuf};

use gg_fs::locations::{Dir, Locations};

use crate::git::{Git, GitError, Repository, UserConfig};
use crate::git_hooks::{GitHookError, HookType, hook_invokes_ggshield};
use crate::utils;

/// The git setting that names the hooks directory.
const HOOKS_PATH_KEY: &str = "core.hooksPath";

/// The git config whose `core.hooksPath` a hooks directory is set in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HooksScope {
    /// The global config of the person, for their repositories.
    Global,
    /// The system config, for the repositories of every user of the machine.
    System,
}

impl HooksScope {
    /// The name of the scope, as git names its config files.
    pub fn name(self) -> &'static str {
        match self {
            HooksScope::Global => "global",
            HooksScope::System => "system",
        }
    }
}

/// The hooks directory of `scope`: its `core.hooksPath`, with `~` expanded, or
/// else the default hooks directory, which this function then sets as its
/// `core.hooksPath`.
pub fn configure_hooks_dir(
    user_config: &UserConfig,
    scope: HooksScope,
) -> Result<PathBuf, GitHookError> {
    if let Some(hooks_dir) = configured_hooks_dir(user_config, scope)? {
        return Ok(hooks_dir);
    }
    let hooks_dir = default_hooks_dir(scope)?;
    set_hooks_dir(user_config, scope, &hooks_dir)?;
    Ok(hooks_dir)
}

/// The `core.hooksPath` of `scope`, with `~` expanded, or `None` if it is unset.
/// An unset `core.hooksPath` is not an error, and a failed git call is.
pub fn configured_hooks_dir(
    user_config: &UserConfig,
    scope: HooksScope,
) -> Result<Option<PathBuf>, GitError> {
    let value = match scope {
        HooksScope::Global => user_config.global_value(HOOKS_PATH_KEY)?,
        HooksScope::System => user_config.system_value(HOOKS_PATH_KEY)?,
    };
    Ok(value.as_deref().map(expand_tilde))
}

/// The hooks directory that ggshield uses for `scope` when its `core.hooksPath`
/// is unset: `git-hooks` in the data directory of ggshield, or in the data
/// directory shared by all users for the system scope.
pub fn default_hooks_dir(scope: HooksScope) -> Result<PathBuf, gg_fs::Error> {
    let dir = match scope {
        HooksScope::Global => Dir::Data,
        HooksScope::System => Dir::SystemData,
    };
    Ok(Locations::current().dir(dir)?.join("git-hooks"))
}

/// Sets `hooks_dir` as the `core.hooksPath` of `scope`.
pub fn set_hooks_dir(
    user_config: &UserConfig,
    scope: HooksScope,
    hooks_dir: &Path,
) -> Result<(), GitError> {
    match scope {
        HooksScope::Global => user_config.set_global_value(HOOKS_PATH_KEY, hooks_dir.as_os_str()),
        HooksScope::System => user_config.set_system_value(HOOKS_PATH_KEY, hooks_dir.as_os_str()),
    }
}

/// The `core.hooksPath` that git uses in the current directory, when it names a
/// directory without ggshield hooks: such a setting of the repository or of the
/// person takes precedence over the hooks of ggshield. A relative path is
/// anchored at the root of the repository. `None` if git uses the hooks of
/// ggshield, if no `core.hooksPath` is set, or if git cannot be asked.
pub fn shadowing_hooks_dir(git: &Git) -> Option<PathBuf> {
    let hooks_path = git.user_config().ok()?.value(HOOKS_PATH_KEY).ok()??;
    let mut hooks_dir = expand_tilde(&hooks_path);
    if hooks_dir.is_relative()
        && let Ok(root) = git
            .current_repository()
            .and_then(|repository| repository.root())
    {
        hooks_dir = root.join(hooks_dir);
    }
    if is_ggshield_hooks_dir(&hooks_dir) {
        return None;
    }
    Some(hooks_dir)
}

/// Whether `hooks_dir` holds a hook script that runs ggshield. For a Husky
/// `.husky/_` directory, whose scripts run those of the parent directory, the
/// parent directory is searched too.
fn is_ggshield_hooks_dir(hooks_dir: &Path) -> bool {
    let mut dirs = vec![hooks_dir];
    if is_husky_hooks_path(hooks_dir)
        && let Some(parent) = hooks_dir.parent()
    {
        dirs.push(parent);
    }
    dirs.iter().any(|dir| {
        [HookType::PreCommit, HookType::PrePush]
            .iter()
            .any(|hook_type| hook_invokes_ggshield(&dir.join(hook_type.name())))
    })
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
    match home_dir() {
        Some(home) => utils::expand_tilde(Path::new(path), &home),
        None => PathBuf::from(path),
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
        // Without the `\\?\` prefix that `std` adds on Windows, as git writes it.
        let root = gg_fs::paths::canonicalize(repository_dir.path()).expect("the root");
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
