//! The global configuration of ggshield.
//! Subcommands should define their own configurations
//! to define command-specific configuration settings
//! using the [crate::config::Setting] builder to build
//! from the collected configuration [crate::config::Sources].
use std::convert::Infallible;
use std::fmt;
use std::io::Error as IoError;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use clap::CommandFactory;
use clap::error::ErrorKind;
use gg_url::{ApiUrl, DashboardUrl, HttpUrl};
use serde_yaml_ng::Error as YamlError;
use tracing::level_filters::LevelFilter;

use crate::cli::GGShield;
pub use crate::config::boolish::{Boolish, deserialize_yaml_bool, yaml_bool};
use crate::config::config_parameter::ConfigParameterValue::{
    CommandArg, DotEnv, Enrollment, ProcessEnv,
};
pub use crate::config::config_parameter::{ConfigParameter, ConfigParameterValue, HasDefault};
pub use crate::config::file::ConfigFile;
pub use crate::config::sources::{Setting, Sources};
use crate::error::Error;

mod boolish;
mod config_parameter;
mod env;
mod file;
mod sources;

/// The log file value that stands for stderr.
const STDERR_LOG_FILE: &str = "-";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{}", .path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: IoError,
    },
    #[error("{}", .path.display())]
    Parse {
        path: PathBuf,
        #[source]
        source: YamlError,
    },
    #[error("Don't know how to load config version {0}")]
    UnsupportedVersion(i64),
    #[error("{}: line {line}, column {column}: {reason}", .path.display())]
    DotEnvSyntax {
        path: PathBuf,
        line: usize,
        column: usize,
        reason: String,
    },
    /// A setting has a value that ggshield cannot use.
    #[error("{name} must be {expected}, not '{value}'")]
    InvalidValue {
        name: &'static str,
        value: String,
        expected: String,
    },
}

/// The configuration of ggshield, consolidated from various sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub config_path: ConfigParameter<PathBuf>,
    pub instance: ConfigParameter<DashboardUrl, HasDefault>,
    pub logging: Logging,
    pub insecure: ConfigParameter<bool, HasDefault>,
    pub ca_bundle: ConfigParameter<PathBuf>,
    pub check_for_updates: ConfigParameter<bool, HasDefault>,
    pub api_key: ConfigParameter<ApiKey>,
    pub api_timeout: ConfigParameter<ApiTimeout, HasDefault>,
    pub user_agent: ConfigParameter<String>,
}

/// Where the log lines of the process go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogOutput {
    Stderr,
    File(PathBuf),
}

impl From<PathBuf> for LogOutput {
    /// Returns the log file at `path`, or stderr if `path` is `-`.
    fn from(path: PathBuf) -> Self {
        if path == Path::new(STDERR_LOG_FILE) {
            Self::Stderr
        } else {
            Self::File(path)
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    /// Returns the key in clear text.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl FromStr for ApiKey {
    type Err = Infallible;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Ok(Self(text.to_owned()))
    }
}

/// How long a step of a request to the API may take, from 1 to 3600 seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiTimeout(Duration);

impl ApiTimeout {
    /// Returns the timeout as a duration.
    pub fn duration(self) -> Duration {
        self.0
    }
}

impl Default for ApiTimeout {
    fn default() -> Self {
        Self(Duration::from_secs(60))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the API timeout must be a whole number of seconds between 1 and 3600")]
pub struct InvalidApiTimeout;

impl FromStr for ApiTimeout {
    type Err = InvalidApiTimeout;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim().parse::<u64>() {
            Ok(seconds @ 1..=3600) => Ok(Self(Duration::from_secs(seconds))),
            _ => Err(InvalidApiTimeout),
        }
    }
}

/// An API URL as it is written. Its dashboard URL drops a trailing `/v1` path, which
/// gets a warning, as in the Python ggshield.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct WrittenApiUrl {
    url: ApiUrl,
    v1_path: bool,
}

impl FromStr for WrittenApiUrl {
    type Err = gg_url::Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let written: HttpUrl = text.parse()?;
        let path = written.path();
        Ok(Self {
            url: text.parse()?,
            v1_path: path.strip_suffix('/').unwrap_or(path).ends_with("/v1"),
        })
    }
}

impl WrittenApiUrl {
    /// The dashboard URL of the instance that the API URL belongs to.
    pub(crate) fn into_dashboard_url(self) -> DashboardUrl {
        DashboardUrl::from(self.url)
    }

    /// The warning about a `/v1` path, if the API URL ends with one.
    pub(crate) fn warning(&self) -> Option<String> {
        if self.v1_path {
            Some("Unexpected /v1 path in your URL configuration".to_owned())
        } else {
            None
        }
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(..)")
    }
}

/// Where ggshield logs, and from which level. Unlike [`Config`], it does not read
/// the settings of the API, so a command that never calls it can load it alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logging {
    pub verbosity: ConfigParameter<LevelFilter, HasDefault>,
    pub log_output: ConfigParameter<LogOutput>,
}

impl Logging {
    /// Returns the logging that `--log-file`, `GITGUARDIAN_LOG_FILE`, `--debug` and
    /// `--verbose` set in `sources`.
    pub fn load(sources: &Sources) -> Result<Self, Error> {
        let log_file = non_empty(
            sources.setting(
                Setting::new()
                    .option("log_file")
                    .variable("GITGUARDIAN_LOG_FILE"),
            )?,
        );
        let mut log_output: ConfigParameter<LogOutput> = log_file
            .values()
            .iter()
            .map(|path| path.clone().map(LogOutput::from))
            .collect();
        if log_output.value().is_none() {
            let debug = sources.flag(Setting::new().option("debug").key("debug"));
            log_output = debug
                .values()
                .iter()
                .filter(|debug| *debug.get())
                .map(|debug| debug.clone().map(|_| LogOutput::Stderr))
                .collect();
        }

        let verbose = sources.setting::<u8, _>(Setting::new().option("verbose"))?;
        let mut verbosity = ConfigParameter::with_default(LevelFilter::INFO);
        match (log_output.values().first(), verbose.value().copied()) {
            (Some(output), _) => verbosity.push(output.clone().map(|_| LevelFilter::TRACE)),
            (None, Some(2..)) => verbosity.push(CommandArg(LevelFilter::TRACE)),
            (None, Some(1)) => verbosity.push(CommandArg(LevelFilter::DEBUG)),
            _ => {}
        }
        Ok(Self {
            verbosity,
            log_output,
        })
    }
}

impl Config {
    /// Returns the config that `sources` give, and what the user should know about
    /// it, such as a deprecated setting or a URL that ggshield corrected. The
    /// instance that the machine is enrolled with, `enrolled_instance`, replaces
    /// the built-in default instance.
    pub fn load(
        sources: &Sources,
        enrolled_instance: Option<DashboardUrl>,
    ) -> Result<(Self, Vec<String>), Error> {
        let config_path = sources.setting(Setting::new().option("config_path"))?;
        let mut warnings = sources.warnings();

        let mut instance = sources.setting(
            Setting::new()
                .variable("GITGUARDIAN_INSTANCE")
                .key("instance")
                .default_value(DashboardUrl::default()),
        )?;
        let instance_option =
            sources.setting::<DashboardUrl, _>(Setting::new().option("instance"))?;
        for value in instance_option.values() {
            instance.push(value.clone().map(|DashboardUrl(url)| {
                url.origin()
                    .ascii_serialization()
                    .parse::<ApiUrl>()
                    .map(DashboardUrl::from)
                    .unwrap_or(DashboardUrl(url))
            }));
        }
        let api_url =
            sources.setting::<WrittenApiUrl, _>(Setting::new().variable("GITGUARDIAN_API_URL"))?;
        let instance_in_environment = instance
            .values()
            .iter()
            .any(|value| matches!(value, ProcessEnv(_) | DotEnv(_)));
        if !instance_in_environment {
            if instance_option.value().is_none() {
                warnings.extend(api_url.value().and_then(WrittenApiUrl::warning));
            }
            for value in api_url.values() {
                instance.push(value.clone().map(WrittenApiUrl::into_dashboard_url));
            }
        }
        if let Some(enrolled_instance) = enrolled_instance {
            instance.push(Enrollment(enrolled_instance));
        }

        let logging = Logging::load(sources)?;

        let ResolvedInsecure { insecure, warning } = resolve_insecure(sources);
        warnings.extend(warning);

        let mut ca_bundle =
            non_empty(sources.setting(Setting::new().variable("REQUESTS_CA_BUNDLE"))?);
        if ca_bundle.value().is_none() {
            ca_bundle = non_empty(sources.setting(Setting::new().variable("CURL_CA_BUNDLE"))?);
        }

        let check = sources.flag(Setting::new().option("check_for_updates"));
        let no_check = sources.flag(Setting::new().option("no_check_for_updates"));
        let mut check_for_updates = ConfigParameter::with_default(true);
        match (check.value().copied(), no_check.value().copied()) {
            (Some(true), Some(true)) => {
                let conflict = GGShield::command().error(
                    ErrorKind::ArgumentConflict,
                    "the argument '--check-for-updates' cannot be used with '--no-check-for-updates'",
                );
                return Err(conflict.into());
            }
            (Some(true), _) => check_for_updates.push(CommandArg(true)),
            (_, Some(true)) => check_for_updates.push(CommandArg(false)),
            _ => {}
        }

        let api_key = sources.setting(Setting::new().variable("GITGUARDIAN_API_KEY"))?;
        let api_timeout = sources.setting(
            Setting::new()
                .variable("GITGUARDIAN_API_TIMEOUT")
                .key("api_timeout")
                .default_value(ApiTimeout::default()),
        )?;
        let user_agent = sources.setting(Setting::new().variable("GG_USER_AGENT"))?;

        let config = Self {
            config_path,
            instance,
            logging,
            insecure,
            ca_bundle,
            check_for_updates,
            api_key,
            api_timeout,
            user_agent,
        };
        Ok((config, warnings))
    }
}

/// The `insecure` setting, and what the user should know about how it was given.
pub struct ResolvedInsecure {
    /// Whether ggshield skips the verification of TLS certificates.
    pub insecure: ConfigParameter<bool, HasDefault>,
    /// A warning if the deprecated `--allow-self-signed` is given.
    pub warning: Option<String>,
}

/// Returns the `insecure` setting of `sources`.
pub fn resolve_insecure(sources: &Sources) -> ResolvedInsecure {
    let mut insecure = sources.flag(
        Setting::new()
            .option("insecure")
            .key("insecure")
            .default_value(false),
    );
    let allow_self_signed = sources.flag(Setting::new().option("allow_self_signed"));
    if allow_self_signed.value() != Some(&true) {
        return ResolvedInsecure {
            insecure,
            warning: None,
        };
    }
    insecure.push(CommandArg(true));
    let warning = "The --allow-self-signed option is deprecated. Use --insecure instead.";
    ResolvedInsecure {
        insecure,
        warning: Some(warning.to_owned()),
    }
}

/// Returns `paths` without the empty paths. An empty path counts as not set.
fn non_empty(paths: ConfigParameter<PathBuf>) -> ConfigParameter<PathBuf> {
    paths
        .values()
        .iter()
        .filter(|path| !path.get().as_os_str().is_empty())
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::env::{remove_var, set_var, var_os};
    use std::fs::write;
    use std::path::Path;

    use clap::{Args, Command};
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::cli::GlobalOptions;
    use crate::utils::test_utils::exclusive;

    const VARIABLES: [&str; 8] = [
        "GITGUARDIAN_INSTANCE",
        "GITGUARDIAN_API_URL",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GITGUARDIAN_API_KEY",
        "GITGUARDIAN_API_TIMEOUT",
        "GITGUARDIAN_LOG_FILE",
        "GITGUARDIAN_DONT_LOAD_ENV",
    ];

    fn config(variables: &[(&str, &str)], arguments: &[&str]) -> (Config, Vec<String>) {
        enrolled_config(variables, arguments, None)
    }

    fn enrolled_config(
        variables: &[(&str, &str)],
        arguments: &[&str],
        enrolled_instance: Option<DashboardUrl>,
    ) -> (Config, Vec<String>) {
        let _guard = exclusive();
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(".gitguardian.yaml");
        write(&path, "version: 2\n").expect("write");
        let saved: Vec<_> = VARIABLES.iter().map(|name| (*name, var_os(name))).collect();
        unsafe {
            for name in VARIABLES {
                remove_var(name);
            }
            set_var("GITGUARDIAN_DONT_LOAD_ENV", "1");
            for (name, value) in variables {
                set_var(name, value);
            }
        }
        let config_path = path.to_str().expect("utf-8 path");
        let matches = GlobalOptions::augment_args(Command::new("ggshield"))
            .try_get_matches_from(
                ["ggshield", "--config-path", config_path]
                    .iter()
                    .chain(arguments),
            )
            .expect("arguments");
        let config =
            Sources::load(matches).and_then(|sources| Config::load(&sources, enrolled_instance));
        unsafe {
            for (name, value) in saved {
                match value {
                    Some(value) => set_var(name, value),
                    None => remove_var(name),
                }
            }
        }
        config.expect("config")
    }

    /// GIVEN CA bundle variables that are set, empty or missing
    /// WHEN the config is loaded
    /// THEN `REQUESTS_CA_BUNDLE` wins unless it is empty, and `CURL_CA_BUNDLE`
    /// is the fallback.
    #[parameterized(
        requests_bundle = {
            &[("REQUESTS_CA_BUNDLE", "/requests.pem"), ("CURL_CA_BUNDLE", "/curl.pem")],
            Some("/requests.pem")
        },
        empty_requests_bundle = {
            &[("REQUESTS_CA_BUNDLE", ""), ("CURL_CA_BUNDLE", "/curl.pem")],
            Some("/curl.pem")
        },
        curl_bundle = { &[("CURL_CA_BUNDLE", "/curl.pem")], Some("/curl.pem") },
        empty_bundles = { &[("REQUESTS_CA_BUNDLE", ""), ("CURL_CA_BUNDLE", "")], None },
    )]
    fn the_ca_bundle_falls_back_to_the_curl_bundle(
        variables: &[(&str, &str)],
        expected: Option<&str>,
    ) {
        let (config, _) = config(variables, &[]);

        assert_eq!(
            config.ca_bundle.value().map(PathBuf::as_path),
            expected.map(Path::new)
        );
    }

    /// GIVEN an instance with a path, a port, a query or a SaaS API host
    /// WHEN it is given with `--instance`, or in `GITGUARDIAN_INSTANCE`
    /// THEN the option keeps only the scheme, the host and the port, and turns a SaaS
    /// API URL into its dashboard URL. The variable keeps its path.
    #[parameterized(
        path = {
            &[],
            &["--instance", "https://gg.example.com/some/path"],
            "https://gg.example.com"
        },
        port_and_query = {
            &[],
            &["--instance", "https://gg.example.com:8443/a?b=c#d"],
            "https://gg.example.com:8443"
        },
        saas_api = {
            &[],
            &["--instance", "https://api.gitguardian.com"],
            "https://dashboard.gitguardian.com"
        },
        saas_regional_api = {
            &[],
            &["--instance", "https://api.eu1.gitguardian.com/v1"],
            "https://dashboard.eu1.gitguardian.com"
        },
        saas_api_with_port = {
            &[],
            &["--instance", "https://api.gitguardian.com:8443"],
            "https://dashboard.gitguardian.com:8443"
        },
        other_saas_api = {
            &[],
            &["--instance", "https://api.staging.gitguardian.tech"],
            "https://dashboard.staging.gitguardian.tech"
        },
        numbered_saas_api = {
            &[],
            &["--instance", "https://api-1234.gitguardian.com"],
            "https://dashboard-1234.gitguardian.com"
        },
        saas_dashboard = {
            &[],
            &["--instance", "https://dashboard.gitguardian.com/workspace/1"],
            "https://dashboard.gitguardian.com"
        },
        variable_with_path = {
            &[("GITGUARDIAN_INSTANCE", "https://gg.example.com/some/path")],
            &[],
            "https://gg.example.com/some/path"
        },
    )]
    fn the_instance_option_keeps_only_the_origin(
        variables: &[(&str, &str)],
        arguments: &[&str],
        expected: &str,
    ) {
        let (config, _) = config(variables, arguments);

        assert_eq!(config.instance.value().to_string(), expected);
    }

    /// GIVEN `GITGUARDIAN_API_URL` with or without a trailing `/v1`, alone or behind
    /// another instance
    /// WHEN the config is loaded
    /// THEN a warning says that the `/v1` path is unexpected, only when the API URL
    /// gives the instance.
    #[parameterized(
        v1 = { &[("GITGUARDIAN_API_URL", "https://gg.example.com/exposed/v1")], &[], true },
        v1_and_slash = {
            &[("GITGUARDIAN_API_URL", "https://gg.example.com/exposed/v1/")],
            &[],
            true
        },
        v1_and_query = {
            &[("GITGUARDIAN_API_URL", "https://gg.example.com/exposed/v1?x=1")],
            &[],
            true
        },
        without_v1 = { &[("GITGUARDIAN_API_URL", "https://gg.example.com/exposed")], &[], false },
        host_named_v1 = { &[("GITGUARDIAN_API_URL", "https://v1")], &[], false },
        behind_the_variable = {
            &[
                ("GITGUARDIAN_API_URL", "https://gg.example.com/exposed/v1"),
                ("GITGUARDIAN_INSTANCE", "https://gg.example.com"),
            ],
            &[],
            false
        },
        behind_the_option = {
            &[("GITGUARDIAN_API_URL", "https://gg.example.com/exposed/v1")],
            &["--instance", "https://gg.example.com"],
            false
        },
    )]
    fn a_v1_path_in_the_api_url_is_a_warning(
        variables: &[(&str, &str)],
        arguments: &[&str],
        expected: bool,
    ) {
        let (_, warnings) = config(variables, arguments);

        let warned = warnings.contains(&"Unexpected /v1 path in your URL configuration".to_owned());
        assert_eq!(warned, expected);
    }

    /// GIVEN the deprecated `--allow-self-signed` option
    /// WHEN the config is loaded
    /// THEN certificates are not verified, and a warning says to use `--insecure`.
    #[test]
    fn allow_self_signed_is_insecure_with_a_warning() {
        let (config, warnings) = config(&[], &["--allow-self-signed"]);

        assert!(*config.insecure.value());
        assert_eq!(
            warnings,
            ["The --allow-self-signed option is deprecated. Use --insecure instead."]
        );
    }

    /// GIVEN the verbose, debug and log file options
    /// WHEN the config is loaded
    /// THEN one `-v` shows debug logs, and two, `--debug` or a log file show trace
    /// logs.
    #[parameterized(
        default = { &[], LevelFilter::INFO },
        verbose = { &["-v"], LevelFilter::DEBUG },
        very_verbose = { &["-vv"], LevelFilter::TRACE },
        debug = { &["--debug"], LevelFilter::TRACE },
        log_file = { &["-v", "--log-file", "run.log"], LevelFilter::TRACE },
    )]
    fn the_options_set_the_verbosity(arguments: &[&str], expected: LevelFilter) {
        let (config, _) = config(&[], arguments);

        assert_eq!(*config.logging.verbosity.value(), expected);
    }

    /// GIVEN the debug and log file options and `GITGUARDIAN_LOG_FILE`
    /// WHEN the config is loaded
    /// THEN a log file wins over `--debug`, the option wins over the variable, `-`
    /// is stderr and an empty variable is ignored.
    #[parameterized(
        no_log_output = { &[], &[], None },
        debug = { &[], &["--debug"], Some(LogOutput::Stderr) },
        stderr_as_file = { &[], &["--log-file", "-"], Some(LogOutput::Stderr) },
        file = { &[], &["--log-file", "run.log"], Some(LogOutput::File("run.log".into())) },
        file_and_debug = {
            &[],
            &["--log-file", "run.log", "--debug"],
            Some(LogOutput::File("run.log".into()))
        },
        variable = {
            &[("GITGUARDIAN_LOG_FILE", "variable.log")],
            &[],
            Some(LogOutput::File("variable.log".into()))
        },
        variable_and_debug = {
            &[("GITGUARDIAN_LOG_FILE", "variable.log")],
            &["--debug"],
            Some(LogOutput::File("variable.log".into()))
        },
        variable_and_option = {
            &[("GITGUARDIAN_LOG_FILE", "variable.log")],
            &["--log-file", "run.log"],
            Some(LogOutput::File("run.log".into()))
        },
        empty_variable = { &[("GITGUARDIAN_LOG_FILE", "")], &[], None },
    )]
    fn the_log_output_comes_from_the_log_file_or_debug(
        variables: &[(&str, &str)],
        arguments: &[&str],
        expected: Option<LogOutput>,
    ) {
        let (config, _) = config(variables, arguments);

        assert_eq!(config.logging.log_output.value(), expected.as_ref());
    }

    /// GIVEN `GITGUARDIAN_API_URL` without an instance in the environment
    /// WHEN the config is loaded
    /// THEN the instance is the dashboard of the API.
    #[test]
    fn the_api_url_gives_the_instance() {
        let api_url = "https://api.eu1.gitguardian.com";

        let (config, _) = config(&[("GITGUARDIAN_API_URL", api_url)], &[]);

        let expected = DashboardUrl::from(ApiUrl::from_str(api_url).expect("API URL"));
        assert_eq!(config.instance.value(), &expected);
    }

    /// GIVEN a machine that is enrolled with an instance
    /// WHEN the config is loaded
    /// THEN that instance replaces the built-in default, and an instance from the
    /// environment, the API URL or the options wins over it.
    #[parameterized(
        nothing_else = { &[], &[], "https://dashboard.enrolled.example.com" },
        variable = {
            &[("GITGUARDIAN_INSTANCE", "https://dashboard.example.com")],
            &[],
            "https://dashboard.example.com"
        },
        api_url = {
            &[("GITGUARDIAN_API_URL", "https://api.eu1.gitguardian.com")],
            &[],
            "https://dashboard.eu1.gitguardian.com"
        },
        option = {
            &[],
            &["--instance", "https://dashboard.example.com"],
            "https://dashboard.example.com"
        },
    )]
    fn the_enrolled_instance_replaces_the_default_only(
        variables: &[(&str, &str)],
        arguments: &[&str],
        expected: &str,
    ) {
        let enrolled = DashboardUrl::from_str("https://dashboard.enrolled.example.com");

        let (config, _) = enrolled_config(variables, arguments, enrolled.ok());

        let expected = DashboardUrl::from_str(expected).expect("instance");
        assert_eq!(config.instance.value(), &expected);
    }

    /// GIVEN `GITGUARDIAN_INSTANCE` and `GITGUARDIAN_API_URL`
    /// WHEN the config is loaded
    /// THEN the instance of the environment is the only value.
    #[test]
    fn the_instance_of_the_environment_wins_over_the_api_url() {
        let instance = "https://dashboard.example.com";

        let (config, _) = config(
            &[
                ("GITGUARDIAN_INSTANCE", instance),
                ("GITGUARDIAN_API_URL", "https://api.eu1.gitguardian.com"),
            ],
            &[],
        );

        let expected = DashboardUrl::from_str(instance).expect("instance");
        assert_eq!(
            config.instance.values(),
            [ConfigParameterValue::ProcessEnv(expected)]
        );
    }

    /// GIVEN an API key
    /// WHEN it is formatted for debugging
    /// THEN the key itself does not appear.
    #[test]
    fn an_api_key_is_hidden_from_debug_output() {
        let api_key = ApiKey::from_str("ggtt-v-12345").expect("api key");

        assert!(!format!("{api_key:?}").contains("12345"));
    }

    /// GIVEN an API timeout as text
    /// WHEN it is parsed
    /// THEN only whole seconds from 1 to 3600 are accepted.
    #[parameterized(
        lowest = { "1", Some(1) },
        highest = { "3600", Some(3600) },
        zero = { "0", None },
        over_an_hour = { "3601", None },
        fraction = { "1.5", None },
        negative = { "-5", None },
    )]
    fn an_api_timeout_is_whole_seconds_up_to_an_hour(text: &str, expected: Option<u64>) {
        let timeout = ApiTimeout::from_str(text).ok();

        assert_eq!(
            timeout.map(|timeout| timeout.duration().as_secs()),
            expected
        );
    }
}
