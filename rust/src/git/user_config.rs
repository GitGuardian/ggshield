//! The git config of the person who runs ggshield.

use std::env::current_dir;
use std::ffi::OsStr;

use crate::git::repository::{ConfigFiles, Runner, config_value};
use crate::git::{Git, GitError};

/// Runs `git config` with the global and system config that git finds itself,
/// such as `GIT_CONFIG_GLOBAL`, `~/.gitconfig` or the XDG file, and not with
/// the global config of `GitOptions`. It needs no repository.
pub struct UserConfig<'git> {
    runner: Runner<'git>,
}

impl Git {
    /// The git config of the person. Its git commands run in the current
    /// directory. Fails if no git is found on `PATH`, or if the current directory
    /// cannot be read.
    pub fn user_config(&self) -> Result<UserConfig<'_>, GitError> {
        let directory = current_dir().map_err(GitError::CurrentDirectory)?;
        Ok(UserConfig {
            runner: Runner::new(self, directory, ConfigFiles::User)?,
        })
    }
}

impl UserConfig<'_> {
    /// The value of `key` in the global git config, or `None` if it is unset.
    pub fn global_value(&self, key: &str) -> Result<Option<String>, GitError> {
        config_value(self.runner.run(["config", "--global", "--get", key]))
    }

    /// Sets `key` to `value` in the global git config.
    pub fn set_global_value(&self, key: &str, value: &OsStr) -> Result<(), GitError> {
        self.set_value("--global", key, value)
    }

    /// The value of `key` in the system git config, or `None` if it is unset.
    /// An unset key is a normal answer, and a failed git call is an error.
    pub fn system_value(&self, key: &str) -> Result<Option<String>, GitError> {
        config_value(self.runner.run(["config", "--system", "--get", key]))
    }

    /// Sets `key` to `value` in the system git config.
    pub fn set_system_value(&self, key: &str, value: &OsStr) -> Result<(), GitError> {
        self.set_value("--system", key, value)
    }

    /// The value of `key` that git uses in the current directory: from the
    /// config of its repository, if any, else the global config, else the system
    /// config. `None` if it is unset.
    /// An unset key is a normal answer, and a failed git call is an error.
    pub fn value(&self, key: &str) -> Result<Option<String>, GitError> {
        config_value(self.runner.run(["config", "--get", key]))
    }

    /// Sets `key` to `value` in the config file of `scope`, `--global` or
    /// `--system`.
    fn set_value(&self, scope: &str, key: &str, value: &OsStr) -> Result<(), GitError> {
        self.runner.run([
            OsStr::new("config"),
            OsStr::new(scope),
            OsStr::new(key),
            value,
        ])?;
        Ok(())
    }
}
