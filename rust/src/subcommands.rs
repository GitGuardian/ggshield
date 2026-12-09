pub mod api_status;
pub mod auth;
pub mod machine;
pub mod secret;

use std::env::args_os;

use tracing::debug;

use crate::config::{Config, Sources};
use crate::error::Error;
use crate::log_output::write_log_lines;
use crate::services::Services;
use crate::ui::Ui;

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
