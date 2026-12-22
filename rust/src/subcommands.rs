pub mod ai;
pub mod api_status;
pub mod auth;
pub mod config;
pub mod honeytoken;
pub mod install;
pub mod machine;
pub mod quota;
pub mod secret;
pub mod token_status;

use std::env::args_os;
use std::time::Duration;

use gg_credential_store::CredentialStore;
use tracing::{debug, warn};

use crate::config::{Config, ConfigError, Logging, Setting, Sources};
use crate::error::Error;
use crate::git::{Git, GitOptions, hide_url_credentials};
use crate::log_output::write_log_lines;
use crate::services::Services;
use crate::ui::Ui;

/// The seconds a git command may run when `GG_GIT_TIMEOUT` does not set them.
const DEFAULT_TIMEOUT_SECONDS: u64 = 45;

/// The largest timeout, in seconds, whose nanoseconds fit in an `i64`.
const MAX_TIMEOUT_SECONDS: i64 = i64::MAX / 1_000_000_000;

/// Returns the config and the services of a command, built from `sources`. Shows the
/// warnings about the config and starts the log output if the config asks for one.
/// The instance that the machine is enrolled with replaces the built-in default.
pub fn build_config_and_services(sources: &Sources) -> Result<(Config, Services), Error> {
    let enrolled_instance = CredentialStore::new().and_then(|store| store.managed_instance());
    let (config, warnings) =
        Config::load(sources, enrolled_instance.as_ref().ok().cloned().flatten())?;
    let ui = start(&config.logging, warnings)?;
    debug!(?config);
    if let Err(error) = &enrolled_instance {
        warn!("the instance of the machine enrollment was not read: {error}");
    }
    let services = Services::new(&config, ui)?;
    Ok((config, services))
}

/// Shows `warnings`, starts the log output if `logging` asks for one, and logs the
/// start of ggshield, without the credentials of the URLs in its arguments. Returns
/// the UI at the verbosity of `logging`.
pub fn start(logging: &Logging, warnings: Vec<String>) -> Result<Ui, Error> {
    let ui = Ui::new(*logging.verbosity.value());
    for warning in warnings {
        ui.warning(warning);
    }
    if let Some(output) = logging.log_output.value() {
        write_log_lines(output, &ui)?;
    }
    let arguments: Vec<_> = args_os()
        .map(|argument| hide_url_credentials(&argument.to_string_lossy()))
        .collect();
    debug!(
        ?arguments,
        version = env!("GGSHIELD_VERSION"),
        "ggshield started"
    );
    Ok(ui)
}

/// Returns the git of `GG_GIT_TIMEOUT` (seconds, default 45) and `GG_GIT_CONFIG`.
///
/// Fails with `ConfigError::InvalidValue` if the timeout is not an integer from 1
/// to `MAX_TIMEOUT_SECONDS`.
pub fn git(sources: &Sources) -> Result<Git, Error> {
    let timeout = sources.setting::<String, _>(Setting::new().variable("GG_GIT_TIMEOUT"))?;
    let timeout = match timeout.value() {
        None => DEFAULT_TIMEOUT_SECONDS,
        Some(text) => match text.parse::<i64>() {
            Ok(seconds @ 1..=MAX_TIMEOUT_SECONDS) => seconds.unsigned_abs(),
            _ => {
                return Err(ConfigError::InvalidValue {
                    name: "GG_GIT_TIMEOUT",
                    value: text.clone(),
                    expected: format!("a number of seconds from 1 to {MAX_TIMEOUT_SECONDS}"),
                }
                .into());
            }
        },
    };
    let global_config = sources.setting::<String, _>(Setting::new().variable("GG_GIT_CONFIG"))?;
    Ok(Git::new(GitOptions {
        timeout: Duration::from_secs(timeout),
        global_config: global_config.value().cloned().unwrap_or_default().into(),
    }))
}
