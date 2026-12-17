//! `ggshield machine renew` replaces the machine access token of this machine with a
//! new one, so that the token of an active machine does not expire.
use std::time::Duration;

use clap::{ArgAction, Args};
use gg_credential_store::{
    Cause as StoreCause, Credential, CredentialStore, ReadRequest, Source, StoreOutcome, TokenInfo,
    TokenType,
};
use gg_machine_info::User;
use gg_url::DashboardUrl;
use gitguardian_api::api::v1::api_token::{CreateApiToken, RetrieveCurrentApiToken};
use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_api::models::api_token::r#type::ApiTokenType;
use gitguardian_client::Error as ClientError;

use crate::cli::{CommandInfo, InstanceArgs};
use crate::config::Config;
use crate::error::{Cause, ENROLL_AGAIN, Error};
use crate::exit_code::ExitCode;
use crate::services::{MACHINE_MISMATCH_DETAIL, Services};
use crate::subcommands::machine::keychain_failure;
use crate::telemetry::Telemetry;

const TOKEN_NOT_SAVED: &str = "GitGuardian renewed the machine access token, but the new \
     token could not be saved. The previous token stops working five minutes after the \
     renewal. Ask a workspace admin to revoke the token of this machine, then enroll it again.";
const KEEP_LIFETIME_OF_WORKSPACE: u32 = 0;
/// GitGuardian accepts the previous token for five minutes after a renewal, so a renewal
/// is sent again only within this window.
const RENEWAL_RETRY_WINDOW: Duration = Duration::from_secs(180);

/// The arguments of `ggshield machine renew`.
#[derive(Debug, Args)]
pub struct RenewArgs {
    #[command(flatten)]
    instance: InstanceArgs,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Replaces the machine access token of this machine for the instance of `config`
/// with a new one, with the same scopes.
pub fn run(
    services: &Services,
    config: &Config,
    command_info: &CommandInfo,
) -> Result<ExitCode, Error> {
    if !User::is_current_privileged() {
        return Err(Error::from(Cause::PrivilegesRequired).context(
            "Renewing a machine access token writes a token for all users of the machine.",
        ));
    }
    let instance = config.instance.value();
    let (token, machine_id) = read_machine_token(&services.credential_store, instance)?;

    let telemetry = Telemetry::new(command_info, config).with_machine_id(&machine_id);
    let client = services
        .api_client(config, &telemetry)
        .token(&token)
        .repeatable_posts_for(RENEWAL_RETRY_WINDOW)
        .build()?;
    let current = client
        .send(&RetrieveCurrentApiToken)
        .map_err(renewal_error)?;
    let renewal = CreateApiToken::new(
        String::new(),
        ApiTokenType::MachineAccessToken,
        current.scopes,
        KEEP_LIFETIME_OF_WORKSPACE,
    );
    let renewed = client.send(&renewal).map_err(renewal_error)?;

    let info = TokenInfo {
        token_type: TokenType::MachineAccessToken,
        expire_at: renewed.token.expire_at,
        workspace_id: renewed.token.workspace_id.into(),
        name: renewed.token.name,
        scopes: renewed
            .token
            .scopes
            .iter()
            .map(ToString::to_string)
            .collect(),
    };
    let outcome = services
        .credential_store
        .store(instance, &renewed.key, &info, Some(&machine_id))
        .map_err(|error| Error::from(error).context(TOKEN_NOT_SAVED))?;

    if cfg!(target_os = "macos")
        && let StoreOutcome::MachineFile { reason, path } = &outcome
    {
        services.ui.warning(format_args!(
            "The machine access token is stored in clear text in {}, because {}.",
            path.display(),
            keychain_failure(reason)
        ));
    }
    match info.expire_at {
        Some(date) => services.ui.info(format_args!(
            "The machine access token of this machine is renewed. It expires on {}.",
            date.format("%Y-%m-%d")
        )),
        None => services
            .ui
            .info("The machine access token of this machine is renewed."),
    }
    Ok(ExitCode::Success)
}

/// Returns the machine access token of `instance` and the machine ID it is bound
/// to. A machine without a usable token for `instance` must be enrolled again.
fn read_machine_token(
    store: &CredentialStore,
    instance: &DashboardUrl,
) -> Result<(String, String), Error> {
    let enrollment_required = |reason: String| {
        Error::from(Cause::NoUsableMachineToken)
            .context(reason)
            .context(ENROLL_AGAIN)
    };
    match store.managed_instance() {
        Ok(Some(managed)) if managed == *instance => {}
        Ok(Some(managed)) => {
            return Err(enrollment_required(format!(
                "This machine is enrolled with {managed}, not with {instance}."
            )));
        }
        Ok(None) => {
            return Err(enrollment_required(
                "This machine is not enrolled.".to_owned(),
            ));
        }
        Err(error) => {
            return Err(enrollment_required(format!(
                "The machine access token of this machine cannot be read: {error}."
            )));
        }
    }
    let request = ReadRequest::default().with_interactive(false);
    let skipped = match store.read(instance, &request) {
        Ok(Credential {
            token,
            source: Source::MachineOsStore { machine_id } | Source::MachineFile { machine_id },
        }) => return Ok((token, machine_id)),
        Ok(Credential {
            source:
                Source::UserOsStore {
                    machine_token_skipped,
                }
                | Source::UserFile {
                    machine_token_skipped,
                },
            ..
        }) => machine_token_skipped,
        Ok(Credential {
            source: Source::Explicit,
            ..
        }) => None,
        Err(error) => match error.cause() {
            StoreCause::MachineTokenSkipped(reason) => Some(reason.clone()),
            _ => None,
        },
    };
    Err(enrollment_required(match skipped {
        Some(reason) => {
            format!("The machine access token of this machine cannot be used: {reason}.")
        }
        None => "The machine access token of this machine cannot be used.".to_owned(),
    }))
}

/// Returns the error for a failed call with the machine access token. A 401 means the
/// token was revoked, expired or renewed by another client, so the machine must be
/// enrolled again, as for a token that is not bound to its machine ID. A 404 means
/// the workspace has no machine access tokens, and a 403 with a code is a refusal,
/// such as a blocked machine.
fn renewal_error(error: ClientError) -> Error {
    let ClientError::Api(api_error @ ApiError::Status { status, .. }) = &error else {
        return Cause::from(error).into();
    };
    match (*status, api_error.code()) {
        (StatusCode::UNAUTHORIZED, _) => Error::from(Cause::NoUsableMachineToken)
            .context(
                "GitGuardian rejected the machine access token of this machine: it was revoked, \
                 it expired or another client renewed it.",
            )
            .context(ENROLL_AGAIN),
        (StatusCode::NOT_FOUND, _) => Cause::MachineTokensUnavailable.into(),
        (StatusCode::FORBIDDEN, _)
            if api_error.detail().as_deref() == Some(MACHINE_MISMATCH_DETAIL) =>
        {
            Error::from(Cause::NoUsableMachineToken)
                .context(format!("{}.", Cause::MachineMismatch))
                .context(ENROLL_AGAIN)
        }
        (StatusCode::FORBIDDEN, Some(_)) => {
            let detail = api_error.detail().unwrap_or_default().into_owned();
            Error::from(Cause::MachineRefused(detail))
                .context("The machine access token was not renewed.")
        }
        _ => Cause::from(error).into(),
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;
    use crate::exit_code::ExitCodePolicy;

    /// GIVEN an answer of the API to a call with the machine access token
    /// WHEN it is converted to an error
    /// THEN the exit code tells a machine to enroll again, a workspace without
    /// machine tokens, a refused renewal and another failure apart.
    #[parameterized(
        rejected_token = { 401, r#"{"detail": "Invalid API key."}"#, ExitCode::NoUsableMachineToken },
        no_access = { 404, r#"{"detail": "Not found."}"#, ExitCode::MachineTokensUnavailable },
        blocked = {
            403,
            r#"{"detail": "This machine is blocked.", "code": "machine_blocked"}"#,
            ExitCode::MachineRefused
        },
        forbidden_without_code = { 403, r#"{"detail": "Forbidden."}"#, ExitCode::GenericFailure },
        machine_id_not_bound = {
            403,
            r#"{"detail": "This token is not allowed to act for this machine."}"#,
            ExitCode::NoUsableMachineToken
        },
        machine_id_not_bound_with_a_code = {
            403,
            r#"{"detail": "This token is not allowed to act for this machine.", "code": "x"}"#,
            ExitCode::NoUsableMachineToken
        },
        invalid_data = { 400, r#"{"detail": "Invalid data."}"#, ExitCode::GenericFailure },
        server_error = { 503, "", ExitCode::ServerUnavailable },
    )]
    fn a_renewal_answer_decides_the_exit_code(status: u16, body: &str, expected: ExitCode) {
        let answer = ClientError::Api(ApiError::Status {
            status: StatusCode::from_u16(status).expect("status"),
            detail: body.to_owned(),
        });

        let failure = ExitCodePolicy::default()
            .apply(Err(renewal_error(answer)))
            .expect_err("failure");

        assert_eq!(failure.code, expected);
    }
}
