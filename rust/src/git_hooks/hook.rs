//! The hook script that ggshield writes.

#[cfg(unix)]
use std::fs::{Permissions, set_permissions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use gg_fs::{
    Access, DirOptions, File, Mode, OpenOptions, WriteOptions, create_dir_all_with, read,
    read_to_string, write_with,
};
use regex::{NoExpand, Regex, escape};

use crate::git::GitError;

/// The version stamp of the ggshield lines of a hook script, changed whenever
/// they change.
const HOOK_VERSION: u32 = 2;

/// The text that every hook script of ggshield holds.
const GGSHIELD_HOOK_MARKER: &str = "ggshield secret scan";

/// The pattern of the version stamp line. A hook without one is version 0.
const HOOK_STAMP_PATTERN: &str = r"(?m)^# ggshield-hook-version: *(\d+)";

/// The pattern of the version stamp line as `hook_body` writes it.
const HOOK_STAMP_LINE_PATTERN: &str = r"\n# ggshield-hook-version: *\d+\n";

/// The lines that ran the hook of the repository first, in the hooks that earlier
/// versions of ggshield wrote, byte for byte. `{hook_type}` is replaced with the
/// hook name. The last one is `LOCAL_HOOK_SNIPPET`, written without a version
/// stamp.
const LEGACY_LOCAL_HOOK_SNIPPETS: [&str; 3] = [
    r#"
if [[ -f .git/hooks/{hook_type} ]]; then
    if ! .git/hooks/{hook_type} $@; then
        echo 'Local {hook_type} hook failed, please see output above'
        exit 1
    fi
fi
"#,
    r#"
if [ -f .git/hooks/{hook_type} ]; then
    if ! .git/hooks/{hook_type} "$@"; then
        echo 'Local {hook_type} hook failed, please see output above'
        exit 1
    fi
fi
"#,
    LOCAL_HOOK_SNIPPET,
];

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

/// Who can read and run a hook script and its directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookReaders {
    /// Its owner only (0700).
    Owner,
    /// Every user (0755), for the hooks directory of the system config.
    Everyone,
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
/// `hook_type` in it, executable by `readers`. Returns the path of the script.
///
/// A new script starts with a `/bin/sh` shebang. Appending to a script that
/// does not exist writes a new script.
/// The lines that ggshield writes end with CRLF on Windows.
pub fn create_hook(
    hooks_dir: &Path,
    hook_type: HookType,
    local_hook: LocalHook,
    existing: ExistingHook,
    readers: HookReaders,
) -> Result<PathBuf, GitHookError> {
    // An empty `core.hooksPath` names the current directory, which exists.
    if !hooks_dir.as_os_str().is_empty() {
        create_dir_all_with(hooks_dir, &DirOptions { mode: Mode::Umask })?;
    }
    // As in Python, a failure to make the directory readable by every user is
    // ignored.
    #[cfg(unix)]
    if readers == HookReaders::Everyone {
        let _ = set_permissions(hooks_dir, Permissions::from_mode(0o755));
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
    let mode = match readers {
        HookReaders::Owner => 0o700,
        HookReaders::Everyone => 0o755,
    };
    if append {
        append_to_hook(&hook_path, &text, mode)?;
    } else {
        let options = WriteOptions {
            mode: Mode::Exact(mode),
            follow_symlinks: true,
            in_place: true,
            ..WriteOptions::default()
        };
        write_with(&hook_path, text, &options)?;
    }
    Ok(hook_path)
}

/// Adds `text` at the end of the hook script at `hook_path`, without reading
/// it, and gives the script `mode`.
fn append_to_hook(hook_path: &Path, text: &str, mode: u32) -> Result<(), GitHookError> {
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
    set_permissions(hook_path, Permissions::from_mode(mode)).map_err(write_error)?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Whether `hook_path` is a hook script that runs ggshield. A file that cannot
/// be read is not.
pub fn hook_invokes_ggshield(hook_path: &Path) -> bool {
    read_lossy(hook_path).is_some_and(|text| text.contains(GGSHIELD_HOOK_MARKER))
}

/// Whether `hook_path`, a hook script of ggshield as `hook_invokes_ggshield`
/// tells, was written by an earlier version: its version stamp is missing or
/// older. Panics if `HOOK_STAMP_PATTERN` is not a valid pattern, which is a bug.
pub fn hook_is_outdated(hook_path: &Path) -> bool {
    let Some(text) = read_lossy(hook_path) else {
        return false;
    };
    let stamp = Regex::new(HOOK_STAMP_PATTERN).expect("the stamp pattern is valid");
    let version = stamp
        .captures(&text)
        .and_then(|captures| captures[1].parse::<u32>().ok())
        .unwrap_or(0);
    version < HOOK_VERSION
}

/// Replaces the lines that an earlier version of ggshield wrote in the hook
/// script at `hook_path` with the current ones, and keeps the other lines.
/// Returns `false`, and leaves the script unchanged, when it holds none of the
/// lines that earlier versions wrote, or cannot be read as UTF-8.
/// Panics if a legacy pattern is not valid, which is a bug.
pub fn upgrade_hook(hook_path: &Path, hook_type: HookType) -> Result<bool, GitHookError> {
    let Ok(text) = read_to_string(hook_path) else {
        return Ok(false);
    };
    // As in Python, which reads and writes the script in text mode, lines end
    // with CRLF on Windows.
    let text = if cfg!(windows) {
        text.replace("\r\n", "\n")
    } else {
        text
    };
    let current = hook_body(hook_type, LocalHook::Run);
    for legacy in legacy_hook_bodies(hook_type) {
        let pattern = format!("(?:{HOOK_STAMP_LINE_PATTERN})?{}", escape(&legacy));
        let pattern = Regex::new(&pattern).expect("an escaped body is a valid pattern");
        if !pattern.is_match(&text) {
            continue;
        }
        let mut upgraded = pattern.replace(&text, NoExpand(&current)).into_owned();
        if cfg!(windows) {
            upgraded = upgraded.replace('\n', "\r\n");
        }
        // In place: the script keeps its mode and owner.
        let options = WriteOptions {
            follow_symlinks: true,
            in_place: true,
            ..WriteOptions::default()
        };
        write_with(hook_path, upgraded, &options)?;
        return Ok(true);
    }
    Ok(false)
}

/// The lines that earlier versions of ggshield wrote in a hook script, without
/// their version stamp.
fn legacy_hook_bodies(hook_type: HookType) -> Vec<String> {
    let name = hook_type.name();
    let mut bodies: Vec<String> = LEGACY_LOCAL_HOOK_SNIPPETS
        .iter()
        .map(|snippet| {
            snippet.replace("{hook_type}", name)
                + "\n"
                + &format!("ggshield secret scan {name} \"$@\"\n")
        })
        .collect();
    if hook_type == HookType::PrePush {
        bodies.push(LOCAL_HOOK_PUSH_SNIPPET.replace("{hook_type}", name));
    }
    bodies
}

/// The text of `path`, with invalid UTF-8 dropped, or `None` if it cannot be
/// read.
fn read_lossy(path: &Path) -> Option<String> {
    read(path)
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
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
