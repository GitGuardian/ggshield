//! The hook script that ggshield writes.

#[cfg(unix)]
use std::fs::{Permissions, set_permissions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use gg_fs::{
    Access, DirOptions, File, Mode, OpenOptions, WriteOptions, create_dir_all_with, write_with,
};

use crate::git::GitError;

/// The version stamp of the ggshield lines of a hook script, changed whenever
/// they change.
const HOOK_VERSION: u32 = 2;

/// The POSIX shell lines that run the hook of the repository first. `{hook_type}`
/// is replaced with the hook name.
const LOCAL_HOOK_SNIPPET: &str = r#"
_ggshield_local_hook=$(git rev-parse --git-common-dir)/hooks/{hook_type}
if [ -f "$_ggshield_local_hook" ]; then
    if ! "$_ggshield_local_hook" "$@"; then
        echo 'Local {hook_type} hook failed, please see output above'
        exit 1
    fi
fi
"#;

/// The pre-push variant of `LOCAL_HOOK_SNIPPET`, which passes stdin to both hooks
/// and ends with the scan command.
const LOCAL_HOOK_PUSH_SNIPPET: &str = r#"
_ggshield_local_hook=$(git rev-parse --git-common-dir)/hooks/{hook_type}
if [ -f "$_ggshield_local_hook" ]; then
    _ggshield_stdin=$(cat; printf x)
    _ggshield_stdin=${_ggshield_stdin%x}
    if ! printf '%s' "$_ggshield_stdin" | "$_ggshield_local_hook" "$@"; then
        echo 'Local {hook_type} hook failed, please see output above'
        exit 1
    fi
    printf '%s' "$_ggshield_stdin" | ggshield secret scan {hook_type} "$@"
else
    ggshield secret scan {hook_type} "$@"
fi
"#;

/// A git hook that ggshield installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookType {
    PreCommit,
    PrePush,
}

/// Whether the hook first runs the hook of the repository it runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalHook {
    /// Run the hook in the hooks directory of the repository, then ggshield. A
    /// global hooks directory needs this, because it replaces the hooks directory
    /// of each repository.
    Run,
    /// Run ggshield only.
    Ignore,
}

/// What `create_hook` does with a hook script that already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistingHook {
    /// Fail, and leave the script unchanged.
    Keep,
    /// Write a new script in its place.
    Replace,
    /// Add the lines of ggshield at the end of the script.
    Append,
}

/// Why a hook script could not be installed.
#[derive(Debug, thiserror::Error)]
pub enum GitHookError {
    /// The path of the hook script is a directory.
    #[error("{} is a directory.", .0.display())]
    IsDirectory(PathBuf),
    /// A hook script exists, and `ExistingHook::Keep` was asked.
    #[error("{} already exists.", .0.display())]
    AlreadyExists(PathBuf),
    /// A git command failed, or git was not found.
    #[error(transparent)]
    Git(#[from] GitError),
    /// The hooks directory or the script could not be read or written.
    #[error(transparent)]
    FileSystem(#[from] gg_fs::Error),
    /// The script could not be appended to.
    #[error("cannot write {}", .path.display())]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl HookType {
    /// The name of the hook in git, such as `pre-commit`.
    pub fn name(self) -> &'static str {
        match self {
            HookType::PreCommit => "pre-commit",
            HookType::PrePush => "pre-push",
        }
    }
}

/// Creates `hooks_dir` if it is missing, and writes the hook script of
/// `hook_type` in it, executable by its owner only (0700). Returns the path of
/// the script.
///
/// A new script starts with a `/bin/sh` shebang. Appending to a script that
/// does not exist writes a new script.
/// The lines that ggshield writes end with CRLF on Windows.
pub fn create_hook(
    hooks_dir: &Path,
    hook_type: HookType,
    local_hook: LocalHook,
    existing: ExistingHook,
) -> Result<PathBuf, GitHookError> {
    // An empty `core.hooksPath` names the current directory, which exists.
    if !hooks_dir.as_os_str().is_empty() {
        create_dir_all_with(hooks_dir, &DirOptions { mode: Mode::Umask })?;
    }
    let hook_path = hooks_dir.join(hook_type.name());
    if hook_path.is_dir() {
        return Err(GitHookError::IsDirectory(hook_path));
    }
    let append = match existing {
        _ if !hook_path.exists() => false,
        ExistingHook::Keep => return Err(GitHookError::AlreadyExists(hook_path)),
        ExistingHook::Replace => false,
        ExistingHook::Append => true,
    };
    let mut text = if append {
        String::new()
    } else {
        String::from("#!/bin/sh\n")
    };
    text.push_str(&hook_body(hook_type, local_hook));
    // As in Python, which writes the hook in text mode, lines end with CRLF on
    // Windows.
    if cfg!(windows) {
        text = text.replace('\n', "\r\n");
    }
    if append {
        append_to_hook(&hook_path, &text)?;
    } else {
        let options = WriteOptions {
            mode: Mode::Exact(0o700),
            follow_symlinks: true,
            in_place: true,
            ..WriteOptions::default()
        };
        write_with(&hook_path, text, &options)?;
    }
    Ok(hook_path)
}

/// Adds `text` at the end of the hook script at `hook_path`, without reading
/// it, and makes the script executable by its owner only (0700).
fn append_to_hook(hook_path: &Path, text: &str) -> Result<(), GitHookError> {
    let options = OpenOptions {
        access: Access::Append,
        ..OpenOptions::default()
    };
    let write_error = |source| GitHookError::Write {
        path: hook_path.to_path_buf(),
        source,
    };
    let mut file = File::open_with(hook_path, &options)?;
    file.write_all(text.as_bytes()).map_err(write_error)?;
    #[cfg(unix)]
    set_permissions(hook_path, Permissions::from_mode(0o700)).map_err(write_error)?;
    Ok(())
}

/// The lines of ggshield in a hook script, starting with a newline so that
/// appended lines start on a new line.
fn hook_body(hook_type: HookType, local_hook: LocalHook) -> String {
    let name = hook_type.name();
    let stamp = format!("\n# ggshield-hook-version: {HOOK_VERSION}\n");
    let scan = format!("ggshield secret scan {name} \"$@\"\n");
    match (local_hook, hook_type) {
        (LocalHook::Ignore, _) => stamp + &scan,
        (LocalHook::Run, HookType::PrePush) => {
            stamp + &LOCAL_HOOK_PUSH_SNIPPET.replace("{hook_type}", name)
        }
        (LocalHook::Run, HookType::PreCommit) => {
            stamp + &LOCAL_HOOK_SNIPPET.replace("{hook_type}", name) + "\n" + &scan
        }
    }
}
