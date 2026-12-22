//! Collects the different config sources
//! - CLI arguments
//! - Environment variables loaded from dotenv
//! - Process environment variables
//! - Project-scoped gitguardian YAML config file
//! - User-scoped gitguardian YAML config file
//! - Default configuration settings
//!
//! The module exposes a builder that commands and subcommands should
//! use to build their configurations.
#![cfg_attr(not(test), expect(dead_code))]

use std::error::Error as StdError;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::str::FromStr;

use clap::ArgMatches;
use clap::parser::ValueSource;
use serde::de::DeserializeOwned;

use crate::cli::usage_error;
use crate::config::config_parameter::ConfigParameterValue::{
    CommandArg, DotEnv, GlobalConfig, LocalConfig, ProcessEnv,
};
use crate::config::config_parameter::{ConfigParameter, DefaultState, HasDefault, NoDefault};
use crate::config::env::Env;
use crate::config::file::ConfigFile;
use crate::error::{Cause, Error};

pub struct Setting<T, D: DefaultState = NoDefault> {
    option: Option<&'static str>,
    variable: Option<&'static str>,
    key: Option<&'static str>,
    allow_dot_env: bool,
    /// Whether an empty variable counts as unset.
    ignore_empty_variable: bool,
    default: D::Default<T>,
}

impl<T> Setting<T, NoDefault> {
    pub fn new() -> Self {
        Self {
            option: None,
            variable: None,
            key: None,
            allow_dot_env: true,
            ignore_empty_variable: false,
            default: (),
        }
    }

    pub fn default_value(self, value: T) -> Setting<T, HasDefault> {
        Setting {
            option: self.option,
            variable: self.variable,
            key: self.key,
            allow_dot_env: self.allow_dot_env,
            ignore_empty_variable: self.ignore_empty_variable,
            default: value,
        }
    }
}

impl<T, D: DefaultState> Setting<T, D> {
    pub fn option(mut self, name: &'static str) -> Self {
        self.option = Some(name);
        self
    }

    pub fn variable(mut self, name: &'static str) -> Self {
        self.variable = Some(name);
        self
    }

    pub fn key(mut self, key: &'static str) -> Self {
        self.key = Some(key);
        self
    }

    pub fn without_dot_env(mut self) -> Self {
        self.allow_dot_env = false;
        self
    }

    /// Reads an empty variable as unset. An empty variable in `.env` still hides the
    /// process one.
    pub fn ignore_empty_variable(mut self) -> Self {
        self.ignore_empty_variable = true;
        self
    }
}

impl<T> Default for Setting<T, NoDefault> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Sources {
    args: ArgMatches,
    process: Env,
    dot_env: Option<Env>,
    local: Option<ConfigFile>,
    global: Option<ConfigFile>,
    warnings: Vec<String>,
}

impl Sources {
    pub fn load(args: ArgMatches) -> Result<Self, Error> {
        let process = Env::process();
        let mut warnings = Vec::new();
        let dot_env = Env::dot_env(&process, &mut warnings)?;
        let (local, global) = match argument(&args, "config_path") {
            Some(path) => (None, Some(read_config_path(PathBuf::from(path))?)),
            None => (ConfigFile::local()?, ConfigFile::global()?),
        };
        Ok(Self {
            args,
            process,
            dot_env,
            local,
            global,
            warnings,
        })
    }

    /// What the user should know about how the sources were read: a
    /// `GITGUARDIAN_DOTENV_PATH` that names no file, then the warnings of the global
    /// config file and of the local one.
    pub fn warnings(&self) -> Vec<String> {
        let files = [&self.global, &self.local].into_iter().flatten();
        self.warnings
            .iter()
            .chain(files.flat_map(ConfigFile::warnings))
            .cloned()
            .collect()
    }

    /// Returns the config file that a command changes: the file of `--config-path`,
    /// else the local config file, else a new local one. An existing file is read
    /// again, so it has the keys that `without_local_keys` and `without_global_keys`
    /// removed from the sources.
    pub fn config_file_to_write(&self) -> Result<ConfigFile, Error> {
        let file = if argument(&self.args, "config_path").is_some() {
            &self.global
        } else {
            &self.local
        };
        match file {
            Some(file) => ConfigFile::read_to_change(file.path().to_owned()),
            None => Ok(ConfigFile::new_local()),
        }
    }

    /// Returns the sources without the values of `.env`.
    pub fn without_dot_env(self) -> Self {
        Self {
            dot_env: None,
            ..self
        }
    }

    /// Returns the sources without the root keys `keys` of the local config file.
    pub fn without_local_keys(self, keys: &[&str]) -> Self {
        Self {
            local: self.local.map(|file| file.without_keys(keys)),
            ..self
        }
    }

    /// Returns the sources without the root keys `keys` of the global config file,
    /// or of the file of `--config-path`.
    pub fn without_global_keys(self, keys: &[&str]) -> Self {
        Self {
            global: self.global.map(|file| file.without_keys(keys)),
            ..self
        }
    }

    pub fn setting<T, D: DefaultState>(
        &self,
        setting: Setting<T, D>,
    ) -> Result<ConfigParameter<T, D>, Error>
    where
        T: FromStr,
        T::Err: StdError + Send + Sync + 'static,
    {
        let mut parameter = ConfigParameter::new(setting.default);
        if let Some(name) = setting.option
            && let Some(text) = argument(&self.args, name)
        {
            parameter.push(CommandArg(parse(
                &text,
                format!("option --{}", name.replace('_', "-")),
            )?));
        }
        if let Some(name) = setting.variable {
            // A variable in `.env` replaces the process one, which is then not
            // read, even if invalid.
            let dot_env = self
                .dot_env
                .as_ref()
                .filter(|_| setting.allow_dot_env)
                .and_then(|dot_env| Some((dot_env.get(name)?, dot_env.location(name))));
            let is_unset = |text: &str| setting.ignore_empty_variable && text.is_empty();
            if let Some((text, location)) = dot_env {
                if !is_unset(text) {
                    parameter.push(DotEnv(parse(text, location)?));
                }
            } else if let Some(text) = self.process.get(name)
                && !is_unset(text)
            {
                parameter.push(ProcessEnv(parse(text, self.process.location(name))?));
            }
        }
        if let Some(key) = setting.key {
            if let Some(file) = &self.local
                && let Some(text) = file.text(key)
            {
                parameter.push(LocalConfig(parse(&text, file.location(key))?));
            }
            if let Some(file) = &self.global
                && let Some(text) = file.text(key)
            {
                parameter.push(GlobalConfig(parse(&text, file.location(key))?));
            }
        }
        Ok(parameter)
    }

    /// Returns the value of the variable `name`, from `.env`, or else from the
    /// process environment, without parsing it. It reads a variable whose name is
    /// built at run time, such as `GIT_PUSH_OPTION_<n>`.
    pub fn variable(&self, name: &str) -> Option<&str> {
        self.dot_env
            .as_ref()
            .and_then(|dot_env| dot_env.get(name))
            .or_else(|| self.process.get(name))
    }

    pub fn list<T: DeserializeOwned>(
        &self,
        key: &'static str,
    ) -> Result<ConfigParameter<Vec<T>>, Error> {
        let mut parameter = ConfigParameter::default();
        if let Some(file) = &self.local {
            parameter.push(LocalConfig(file.list(key)?));
        }
        if let Some(file) = &self.global {
            parameter.push(GlobalConfig(file.list(key)?));
        }
        Ok(parameter)
    }

    pub fn flag<D: DefaultState>(&self, setting: Setting<bool, D>) -> ConfigParameter<bool, D> {
        let mut parameter = ConfigParameter::new(setting.default);
        if let Some(name) = setting.option
            && let Some(text) = argument(&self.args, name)
        {
            parameter.push(CommandArg(text == "true"));
        }
        if let Some(name) = setting.variable {
            if let Some(flag) = self.process.flag(name) {
                parameter.push(ProcessEnv(flag));
            }
            if setting.allow_dot_env
                && let Some(dot_env) = &self.dot_env
                && let Some(flag) = dot_env.flag(name)
            {
                parameter.push(DotEnv(flag));
            }
        }
        if let Some(key) = setting.key {
            if let Some(file) = &self.local
                && let Some(flag) = file.flag(key)
            {
                parameter.push(LocalConfig(flag));
            }
            if let Some(file) = &self.global
                && let Some(flag) = file.flag(key)
            {
                parameter.push(GlobalConfig(flag));
            }
        }
        parameter
    }
}

/// Reads the `--config-path` file, with a usage error for a missing or unreadable file or a folder.
fn read_config_path(path: PathBuf) -> Result<ConfigFile, Error> {
    ConfigFile::read(path.clone()).map_err(|error| {
        let problem = match error.cause() {
            _ if path.is_dir() => "is a directory",
            Cause::FileSystem(fs)
                if matches!(fs.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
            {
                "does not exist"
            }
            Cause::FileSystem(fs) if fs.kind() == ErrorKind::PermissionDenied => "is not readable",
            _ => return error,
        };
        let path = path.display();
        usage_error(
            &[],
            format!("Invalid value for '-c' / '--config-path': File '{path}' {problem}."),
        )
    })
}

/// Returns the value of the option `name` on the command line. If it is given at
/// several levels, the one closest to the command is used.
fn argument(args: &ArgMatches, name: &str) -> Option<String> {
    let mut found = None;
    let mut level = Some(args);
    while let Some(args) = level {
        if args.try_contains_id(name).is_ok()
            && args.value_source(name) == Some(ValueSource::CommandLine)
            && let Some(mut values) = args.try_get_raw(name).ok().flatten()
            && let Some(value) = values.next_back()
        {
            found = Some(value.to_string_lossy().into_owned());
        }
        level = args.subcommand().map(|(_, args)| args);
    }
    found
}

fn parse<T>(text: &str, location: String) -> Result<T, Error>
where
    T: FromStr,
    T::Err: StdError + Send + Sync + 'static,
{
    match text.parse() {
        Ok(value) => Ok(value),
        Err(source) => Err(Error::from(Cause::InvalidSetting(Box::new(source))).context(location)),
    }
}

#[cfg(test)]
mod tests {
    use std::env::{remove_var, set_var};
    use std::fs::write;

    use clap::{Arg, Command};
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::config::config_parameter::ConfigParameterValue;
    use crate::utils::test_utils::exclusive;

    const VARIABLE: &str = "GGSHIELD_TEST_SOURCES_VALUE";

    fn sources(arguments: &[&str]) -> Sources {
        sources_with(arguments, "process", "dotenv")
    }

    fn sources_with(arguments: &[&str], process_value: &str, dot_env_value: &str) -> Sources {
        let _guard = exclusive();
        let directory = tempdir().expect("tempdir");
        let file = |name: &str, content: &str| {
            let path = directory.path().join(name);
            write(&path, content).expect("write");
            path
        };
        let dot_env_path = file(".env", &format!("{VARIABLE}={dot_env_value}\n"));
        let local = file("local.yaml", "version: 2\nvalue: local\n");
        let global = file("global.yaml", "version: 2\nvalue: global\n");
        unsafe {
            set_var(VARIABLE, process_value);
            set_var("GITGUARDIAN_DOTENV_PATH", &dot_env_path);
        }
        let process = Env::process();
        let dot_env = Env::dot_env(&process, &mut Vec::new());
        unsafe {
            remove_var(VARIABLE);
            remove_var("GITGUARDIAN_DOTENV_PATH");
        }
        let command = Command::new("ggshield")
            .arg(Arg::new("value").long("value").global(true))
            .subcommand(Command::new("scan").subcommand(Command::new("docset")));
        Sources {
            args: command.try_get_matches_from(arguments).expect("arguments"),
            process,
            dot_env: dot_env.expect(".env"),
            local: Some(ConfigFile::read(local).expect("local config")),
            global: Some(ConfigFile::read(global).expect("global config")),
            warnings: Vec::new(),
        }
    }

    /// GIVEN a value on the command line, in the process environment, in `.env` and
    /// in both config files
    /// WHEN a setting that reads all of them, or all but `.env`, is read
    /// THEN each source contributes its value under its own kind, except the process
    /// environment, which `.env` hides.
    #[parameterized(
        with_dot_env = { Setting::new(), &[
            ConfigParameterValue::CommandArg("cli"),
            ConfigParameterValue::DotEnv("dotenv"),
            ConfigParameterValue::LocalConfig("local"),
            ConfigParameterValue::GlobalConfig("global"),
        ] },
        without_dot_env = { Setting::new().without_dot_env(), &[
            ConfigParameterValue::CommandArg("cli"),
            ConfigParameterValue::ProcessEnv("process"),
            ConfigParameterValue::LocalConfig("local"),
            ConfigParameterValue::GlobalConfig("global"),
        ] },
    )]
    fn each_source_contributes_under_its_own_kind(
        setting: Setting<String>,
        expected: &[ConfigParameterValue<&str>],
    ) {
        let sources = sources(&["ggshield", "--value", "cli"]);

        let parameter = sources
            .setting(setting.option("value").variable(VARIABLE).key("value"))
            .expect("setting");

        let expected: Vec<ConfigParameterValue<String>> = expected
            .iter()
            .cloned()
            .map(|value| value.map(String::from))
            .collect();
        assert_eq!(parameter.values(), expected);
    }

    /// GIVEN a value in the process environment and an empty one in `.env`
    /// WHEN a setting that ignores empty variables, or one that does not, is read
    /// THEN the empty value is unset and still hides the process value, or it is
    /// read.
    #[parameterized(
        ignoring_empty = { Setting::new().ignore_empty_variable(), &[
            ConfigParameterValue::LocalConfig("local"),
            ConfigParameterValue::GlobalConfig("global"),
        ] },
        reading_empty = { Setting::new(), &[
            ConfigParameterValue::DotEnv(""),
            ConfigParameterValue::LocalConfig("local"),
            ConfigParameterValue::GlobalConfig("global"),
        ] },
    )]
    fn an_empty_variable_can_count_as_unset(
        setting: Setting<String>,
        expected: &[ConfigParameterValue<&str>],
    ) {
        let sources = sources_with(&["ggshield"], "process", "");

        let parameter = sources
            .setting(setting.variable(VARIABLE).key("value"))
            .expect("setting");

        let expected: Vec<ConfigParameterValue<String>> = expected
            .iter()
            .cloned()
            .map(|value| value.map(String::from))
            .collect();
        assert_eq!(parameter.values(), expected);
    }

    /// GIVEN an invalid number in the process environment and a valid one in `.env`
    /// WHEN a number setting that reads `.env`, or one that does not, is read
    /// THEN the `.env` value hides the invalid one; without `.env`, it is an error.
    #[parameterized(
        with_dot_env = { Setting::new(), Some(vec![ConfigParameterValue::DotEnv(30)]) },
        without_dot_env = { Setting::new().without_dot_env(), None },
    )]
    fn a_dot_env_value_hides_an_invalid_process_value(
        setting: Setting<u32>,
        expected: Option<Vec<ConfigParameterValue<u32>>>,
    ) {
        let sources = sources_with(&["ggshield"], "not a number", "30");

        let parameter = sources.setting(setting.variable(VARIABLE));

        assert_eq!(
            parameter.ok().map(|parameter| parameter.values().to_vec()),
            expected
        );
    }

    /// GIVEN a local and a global config file, each with the deprecated
    /// `allow_self_signed`
    /// WHEN their versions are checked
    /// THEN the global file's warning comes first.
    #[test]
    fn the_global_file_warns_first() {
        let directory = tempdir().expect("tempdir");
        let file = |name: &str| {
            let path = directory.path().join(name);
            write(&path, "version: 2\nallow_self_signed: true\n").expect("write");
            ConfigFile::read(path).expect("config")
        };
        let sources = Sources {
            args: Command::new("ggshield").get_matches_from(["ggshield"]),
            process: Env::process(),
            dot_env: None,
            local: Some(file("local.yaml")),
            global: Some(file("global.yaml")),
            warnings: Vec::new(),
        };

        let warning = |name: &str| {
            format!(
                "{}: The 'allow_self_signed' option is deprecated. Use 'insecure: true' \
                 instead.",
                directory.path().join(name).display()
            )
        };
        assert_eq!(
            sources.warnings(),
            [warning("global.yaml"), warning("local.yaml")]
        );
    }

    /// GIVEN a global option given after a subcommand
    /// WHEN the setting of the option is read
    /// THEN the value of the subcommand level is found.
    #[test]
    fn an_option_after_a_subcommand_is_found() {
        let sources = sources(&["ggshield", "scan", "--value", "cli"]);

        let parameter = sources
            .setting::<String, _>(Setting::new().option("value"))
            .expect("setting");

        assert_eq!(parameter.value().map(String::as_str), Some("cli"));
    }
}
