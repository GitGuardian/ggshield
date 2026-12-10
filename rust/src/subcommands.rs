pub mod api_status;
pub mod auth;
pub mod honeytoken;
pub mod machine;
pub mod quota;
pub mod secret;

use std::env::args_os;
use std::time::Duration;

use tracing::debug;

use crate::config::{Config, ConfigError, Setting, Sources};
use crate::error::Error;
use crate::git::{Git, GitOptions};
use crate::log_output::write_log_lines;
use crate::services::Services;
use crate::ui::Ui;

/// The seconds a git command may run when `GG_GIT_TIMEOUT` does not set them.
const DEFAULT_TIMEOUT_SECONDS: u64 = 45;

/// The largest timeout, in seconds, whose nanoseconds fit in an `i64`.
const MAX_TIMEOUT_SECONDS: i64 = i64::MAX / 1_000_000_000;

/// Returns the config and the services of a command, built from `sources`. Shows the
/// warnings about the config and starts the log output if the config asks for one.
pub fn build_config_and_services(sources: &Sources) -> Result<(Config, Services), Error> {
    let (config, warnings) = Config::load(sources)?;
    let ui = Ui::new(*config.verbosity.value());
    for warning in warnings {
        ui.warning(warning);
    }
    if let Some(output) = config.log_output.value() {
        write_log_lines(output, &ui)?;
    }
    debug!(
        arguments = ?args_os().collect::<Vec<_>>(),
        version = env!("GGSHIELD_VERSION"),
        "ggshield started"
    );
    debug!(?config);
    let services = Services::new(&config, ui)?;
    Ok((config, services))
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
