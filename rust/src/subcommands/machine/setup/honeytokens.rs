//! The honeytokens step of `machine setup`: a honeytoken of each type the
//! workspace offers, for each user, as `honeytoken plant --type all` plants them.

use gitguardian_api::models::api_token::scope::ApiTokenScope;

use crate::config::Config;
use crate::error::Error;
use crate::honeytoken::{ReconcileRequest, reconcile_targets};
use crate::machine_users::{Privilege, resolve_targets};
use crate::output::Output;
use crate::services::Services;
use crate::telemetry::Telemetry;

/// Plants and synchronizes the honeytokens of each user. Returns whether every
/// deployment succeeded. The error is a client that cannot be built, such as one
/// without an API key, which stops the setup.
pub fn run(
    services: &Services,
    config: &Config,
    telemetry: &Telemetry,
    output: &Output,
) -> Result<bool, Error> {
    let ui = &services.ui;
    let targets = match resolve_targets(None, None) {
        Ok(targets) => targets,
        Err(error) => {
            ui.info(format_args!("could not resolve planting targets: {error}"));
            return Ok(false);
        }
    };
    if targets.is_empty() {
        ui.info("No target users to plant honeytokens for.");
        return Ok(false);
    }
    let client = services
        .api_client(config, telemetry)
        .scopes(&[ApiTokenScope::HoneytokensWrite])
        .build()?;
    let request = ReconcileRequest {
        honeytoken_type: None,
        method: None,
        config: None,
        force: false,
        remove_only: false,
    };
    let failures = reconcile_targets(
        &client,
        &targets,
        &request,
        Privilege::current(),
        output,
        ui,
    )?;
    Ok(failures.is_empty())
}
