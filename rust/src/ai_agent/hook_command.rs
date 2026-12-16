//! The command line that an agent runs for the ggshield AI hook.

use std::env::current_exe;
use std::io;
use std::path::{Path, PathBuf};

use shlex::{split, try_quote};

use crate::dispatch::NATIVE_HOOK_ARGS;

/// The launchers that a package installs on `PATH`. A launcher that resolves to
/// the running ggshield replaces its path, which changes with each upgrade.
#[cfg(unix)]
const STABLE_LAUNCHERS: [&str; 2] = ["/usr/local/bin/ggshield", "/usr/bin/ggshield"];

/// Whether a hook entry is written in the same form as the one ggshield writes:
/// the whole command in one string, or the executable and its arguments apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HookForm {
    Same,
    Changed,
}

/// The hook command written into a settings file: the quoted path of ggshield,
/// followed by `secret scan ai-hook`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookCommand {
    command: String,
    executable: String,
}

impl HookCommand {
    /// Returns the hook command that runs the ggshield at `executable`.
    pub fn new(executable: &Path) -> Self {
        let executable = executable.to_string_lossy().into_owned();
        let command = format!(
            "{} {}",
            quote_executable(&executable),
            NATIVE_HOOK_ARGS.join(" ")
        );
        Self {
            command,
            executable,
        }
    }

    /// The command line, as written into a settings file.
    pub fn as_str(&self) -> &str {
        &self.command
    }

    /// The path of ggshield, as written into a settings file in the exec form.
    pub fn executable(&self) -> &str {
        &self.executable
    }

    /// Whether `installed`, a command found in a settings file, should be
    /// replaced by this command: it runs the AI hook of a ggshield that no longer
    /// exists, or of the same file through another path or in the other form.
    pub(crate) fn replaces(&self, installed: &str, form: HookForm) -> bool {
        if installed == self.command && form == HookForm::Same {
            return false;
        }
        let (Some(installed), Some(new)) = (
            command_executable(installed),
            command_executable(&self.command),
        ) else {
            return false;
        };
        if !is_ggshield_executable(&installed) {
            return false;
        }
        let installed = Path::new(&installed);
        match (canonicalize(installed), canonicalize(&new)) {
            (Err(_), _) => !installed.exists(),
            (Ok(installed), Ok(new)) => installed == new,
            (Ok(_), Err(_)) => false,
        }
    }
}

/// Returns the path of ggshield in `command`, a command found in a settings
/// file, or `None` when it is not a command that ggshield writes: it must be
/// one path followed by `secret scan ai-hook`.
pub(crate) fn command_executable(command: &str) -> Option<String> {
    let suffix = format!(" {}", NATIVE_HOOK_ARGS.join(" "));
    let prefix = command.strip_suffix(&suffix)?;
    if cfg!(windows) {
        // Windows paths hold backslashes, which a POSIX split reads as escapes.
        let prefix = prefix.trim();
        let path = match prefix.strip_prefix('"') {
            Some(quoted) => quoted.strip_suffix('"')?,
            None if prefix.contains(char::is_whitespace) => return None,
            None => prefix,
        };
        if path.is_empty() || path.contains('"') {
            return None;
        }
        return Some(path.to_owned());
    }
    let mut parts = split(prefix)?;
    if parts.len() != 1 {
        return None;
    }
    parts.pop()
}

/// Whether the file name of `executable` names ggshield.
pub(crate) fn is_ggshield_executable(executable: &str) -> bool {
    Path::new(executable)
        .file_name()
        .is_some_and(|name| name.to_string_lossy().contains("ggshield"))
}

/// Returns the canonical form of `path`. On Windows it has no `\\?\` prefix
/// where the path can be written without one, as Python writes it: the hook
/// command holds this path.
fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    gg_fs::paths::canonicalize(path).map_err(|error| io::Error::new(error.kind(), error))
}

/// Returns the path of the ggshield that the hook runs: the running executable,
/// canonical. On Unix, `/usr/local/bin/ggshield` or `/usr/bin/ggshield` replaces
/// it when the launcher resolves to the same file.
pub fn hook_executable() -> io::Result<PathBuf> {
    let executable = canonicalize(current_exe()?)?;
    #[cfg(unix)]
    for launcher in STABLE_LAUNCHERS {
        if canonicalize(launcher).is_ok_and(|target| target == executable) {
            return Ok(PathBuf::from(launcher));
        }
    }
    Ok(executable)
}

/// Returns the hook command for the path of `hook_executable`.
pub fn hook_command() -> io::Result<HookCommand> {
    Ok(HookCommand::new(&hook_executable()?))
}

/// Quotes `path` for the shell that an agent runs the hook command with.
fn quote_executable(path: &str) -> String {
    if cfg!(windows) {
        // Quoted only when needed, for parsers that do not expect quotes.
        return if path.contains(' ') {
            format!("\"{path}\"")
        } else {
            path.to_owned()
        };
    }
    try_quote(path).map_or_else(|_| path.to_owned(), |quoted| quoted.into_owned())
}

#[cfg(all(test, unix))]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN a command found in a settings file
    /// WHEN the path of ggshield is read from it
    /// THEN only a single path followed by the hook arguments is one.
    #[parameterized(
        plain = { "/opt/ggshield secret scan ai-hook", Some("/opt/ggshield") },
        quoted = { "'/my dir/ggshield' secret scan ai-hook", Some("/my dir/ggshield") },
        extra_argument = { "/opt/ggshield --debug secret scan ai-hook", None },
        other_command = { "/opt/ggshield secret scan path", None },
        unbalanced_quote = { "'/opt/ggshield secret scan ai-hook", None },
    )]
    fn the_executable_of_a_command_is_read(command: &str, expected: Option<&str>) {
        assert_eq!(command_executable(command).as_deref(), expected);
    }

    /// GIVEN an installed command whose ggshield no longer exists
    /// WHEN it is compared with the current command
    /// THEN it is replaced, unless it is not a ggshield.
    #[parameterized(
        dead_ggshield = { "/gone/ggshield-1.2/ggshield secret scan ai-hook", true },
        dead_other_tool = { "/gone/other secret scan ai-hook", false },
        user_command = { "my-script.sh", false },
    )]
    fn an_installed_command_is_replaced(installed: &str, expected: bool) {
        let command = HookCommand::new(Path::new("/usr/bin/true"));

        assert_eq!(command.replaces(installed, HookForm::Same), expected);
    }
}
