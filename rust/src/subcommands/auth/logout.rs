//! `ggshield auth logout`: revokes the token of an instance and removes it from
//! the device.

use std::fs::remove_file;
use std::io::ErrorKind;

use clap::{ArgAction, ArgMatches, Args};
use gg_credential_store::{Cause as StoreCause, DeleteOutcome, OsStoreErrorReason, ReadRequest};
use gg_fs::locations::{Dir, Locations};
use gg_url::DashboardUrl;
use gitguardian_client::Error as ClientError;
use tracing::warn;

use crate::cli::CommandInfo;
use crate::config::{Config, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::output::Output;
use crate::services::{Services, login_command};
use crate::subcommands::auth::{OS_STORE, connection_error, user_tokens};
use crate::subcommands::build_config_and_services;
use crate::telemetry::Telemetry;
use gitguardian_api::api::v1::token::RevokeToken;
use gitguardian_api::error::ApiError;

/// The file name of the HasMySecretLeaked token in the cache directory.
const HMSL_TOKEN: &str = "hmsl_token";

/// The options of `ggshield auth logout`.
#[derive(Debug, Args)]
pub struct LogoutArgs {
    /// Revoke the token before removing it from the configuration (default).
    #[arg(long, overrides_with = "no_revoke")]
    revoke: bool,
    /// Remove the token from the configuration without revoking it.
    #[arg(long, overrides_with = "revoke")]
    no_revoke: bool,
    /// URL of the instance to logout from.
    #[arg(long, value_name = "URL")]
    instance: Option<DashboardUrl>,
    /// Remove authentication for all instances.
    #[arg(long)]
    all: bool,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Whether a logout revokes the token on the server before removing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Revocation {
    Revoke,
    Skip,
}

pub fn run(
    args: LogoutArgs,
    matches: ArgMatches,
    command: CommandInfo,
) -> Result<ExitCode, Failure> {
    let sources = match Sources::load(matches) {
        Ok(sources) => sources,
        Err(error) => return ExitCodePolicy::default().apply(Err(error)),
    };
    ExitCodePolicy::default().apply(run_command(&args, &sources, &command))
}

/// Runs `ggshield auth logout`: logs out of the instance of the config, or of
/// every instance with a stored token if `--all` is set.
fn run_command(
    args: &LogoutArgs,
    sources: &Sources,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    let (config, services) = build_config_and_services(sources)?;
    let telemetry = &Telemetry::new(command, &config);
    let output = Output::new(None);
    // The two flags override each other: at most one is set.
    let revocation = if args.revoke || !args.no_revoke {
        Revocation::Revoke
    } else {
        Revocation::Skip
    };
    if args.all {
        for token in user_tokens(&services)? {
            logout(
                &config,
                &services,
                telemetry,
                &token.instance,
                revocation,
                &output,
            )?;
        }
    } else {
        logout(
            &config,
            &services,
            telemetry,
            config.instance.value(),
            revocation,
            &output,
        )?;
    }
    Ok(ExitCode::Success)
}

/// Logs out of `instance`: revokes its token unless `revocation` is `Skip`, removes
/// the cached auth check and the token from the device, and prints the result.
fn logout(
    config: &Config,
    services: &Services,
    telemetry: &Telemetry,
    instance: &DashboardUrl,
    revocation: Revocation,
    output: &Output,
) -> Result<(), Error> {
    let revoked = match revocation {
        Revocation::Revoke => revoke_token(config, services, telemetry, instance)?,
        Revocation::Skip => {
            // Removed before the token, so that a failed removal leaves no cached check.
            services.invalidate_auth_check();
            false
        }
    };
    match services.credential_store.delete(instance)? {
        DeleteOutcome::Removed => {}
        DeleteOutcome::NotStored => return Err(not_logged_in_error(instance)),
        DeleteOutcome::KeptInOsStore(reason) => services.ui.warning(format!(
            "The token of {instance} may still be in the {OS_STORE} ({}).",
            os_store_detail(reason)
        )),
    }
    let action = if revoked { " revoked and" } else { "" };
    output.text(&format!(
        "Successfully logged out for instance {instance}\n\n\
         Your personal access token has been{action} removed from your configuration."
    ))
}

/// Revokes the token of `instance`, and removes the cached auth check and the
/// HasMySecretLeaked token. Returns `false`, without a request, if the token has
/// expired.
fn revoke_token(
    config: &Config,
    services: &Services,
    telemetry: &Telemetry,
    instance: &DashboardUrl,
) -> Result<bool, Error> {
    let request = ReadRequest::default()
        .with_skip_machine_token(true)
        .with_interactive(true);
    let read = services.credential_store.read(instance, &request);
    if let Err(error) = &read
        && matches!(error.cause(), StoreCause::NoToken)
    {
        return Err(not_logged_in_error(instance));
    }
    // Removed before the request, so that a failed logout leaves no cached check.
    services.invalidate_auth_check();
    let token = match read {
        Ok(credential) => credential.token,
        Err(error) if matches!(error.cause(), StoreCause::Expired(_)) => {
            remove_hmsl_token();
            return Ok(false);
        }
        Err(error) => {
            let in_os_store = matches!(
                error.cause(),
                StoreCause::OsStoreDenied
                    | StoreCause::OsStoreUnavailable(_)
                    | StoreCause::OsStoreLocked(_)
            );
            let error = Error::from(error);
            let error = if in_os_store {
                error.context(format!(
                    "The token of {instance} is in the {OS_STORE}, but it cannot be read."
                ))
            } else {
                error
            };
            return Err(error.context(
                "To log out without revoking the token, run: ggshield auth logout --no-revoke",
            ));
        }
    };
    match services
        .api_client(config, telemetry)
        .instance(instance)
        .token(&token)
        .build()?
        .send(&RevokeToken)
    {
        Ok(()) => {}
        // Any client error status means the API refused the token, as in Python.
        Err(ClientError::Api(ApiError::Status { status, .. })) if status.is_client_error() => {
            return Err(Error::from(Cause::Unauthorized)
                .context(
                    "Could not perform the logout command because your token is already \
                     revoked or invalid.",
                )
                .context(
                    "Please try with the following command: ggshield auth logout --no-revoke",
                ));
        }
        Err(error) => return Err(connection_error(error, instance)),
    }
    remove_hmsl_token();
    Ok(true)
}

/// Why the OS store kept a token.
fn os_store_detail(reason: OsStoreErrorReason) -> String {
    match reason {
        OsStoreErrorReason::Disabled => "GGSHIELD_NO_KEYRING is set".to_owned(),
        OsStoreErrorReason::UnsupportedCaller => "this installation cannot use it".to_owned(),
        OsStoreErrorReason::Locked => "it is locked".to_owned(),
        OsStoreErrorReason::Unavailable(detail) | OsStoreErrorReason::Refused(detail) => detail,
    }
}

/// The error for an instance without a stored token.
fn not_logged_in_error(instance: &DashboardUrl) -> Error {
    Error::from(Cause::MissingApiKey)
        .context(format!("No token found for instance {instance}."))
        .context(format!(
            "First try to login by running: {}",
            login_command(instance)
        ))
}

/// Removes the HasMySecretLeaked token from the cache directory, and logs any
/// failure other than a missing file.
fn remove_hmsl_token() {
    let Ok(directory) = Locations::current().dir(Dir::Cache) else {
        return;
    };
    let path = directory.join(HMSL_TOKEN);
    if let Err(error) = remove_file(&path)
        && error.kind() != ErrorKind::NotFound
    {
        warn!("Could not remove {}: {error}", path.display());
    }
}
