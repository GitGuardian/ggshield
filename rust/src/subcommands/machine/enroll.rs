//! `ggshield machine enroll` exchanges an enrollment token for the machine access
//! token of this machine and saves it for all users of the machine.
use std::hash::{BuildHasher, RandomState};
use std::thread;
use std::time::Duration;

use clap::{ArgAction, Args};
use gg_credential_store::{Credential, ReadRequest, Source, StoreOutcome, TokenInfo, TokenType};
use gg_machine_info::{Hostname, MachineId, OperatingSystem, User};
use gg_url::DashboardUrl;
use gitguardian_api::api::v1::api_token::RetrieveCurrentApiToken;
use gitguardian_api::api::v1::machine_token::EnrollMachine;
use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use gitguardian_api::models::machine_token::MachineEnrollment;
use gitguardian_api::models::machine_token::error_code::MachineAccessTokenErrorCode;
use gitguardian_client::Error as ClientError;
use gitguardian_client::ureq::Client;
use tracing::warn;

use crate::cli::{CommandInfo, InstanceArgs};
use crate::config::{ApiKey, Config, Setting, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::services::Services;
use crate::subcommands::machine::keychain_failure;
use crate::subcommands::secret::scan::ai_hook::ApiError as ServerError;
use crate::telemetry::Telemetry;

const ENROLLMENT_TOKEN: &str = "GITGUARDIAN_ENROLLMENT_TOKEN";
const UNKNOWN_HOSTNAME: &str = "unknown";
const UNKNOWN_WORKSPACE_ID: u64 = 0;
const ENROLLMENT_ATTEMPTS: u32 = 3;
const RETRY_MIN_WAIT: Duration = Duration::from_secs(2);
const RETRY_JITTER_MILLIS: u64 = 4000;
const TOKEN_NOT_SAVED: &str = "The machine is enrolled, but its machine access token could not be saved. \
     Ask a workspace admin to revoke the token of this machine, then enroll it again.";
const TOKEN_NOT_HELD: &str = "GitGuardian already issued a machine access token to this machine, \
     but this machine does not hold it. Ask a workspace admin to revoke the token of this \
     machine, then enroll it again.";

/// The arguments of `ggshield machine enroll`.
#[derive(Debug, Args)]
pub struct EnrollArgs {
    #[command(flatten)]
    instance: InstanceArgs,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Enrolls this machine with the instance of `config`, unless it already holds a
/// machine access token that the instance accepts.
pub fn run(
    services: &Services,
    sources: &Sources,
    config: &Config,
    command_info: &CommandInfo,
) -> Result<ExitCode, Error> {
    if !User::is_current_privileged() {
        return Err(Error::from(Cause::PrivilegesRequired)
            .context("Enrolling a machine writes a token for all of its users."));
    }
    let telemetry = Telemetry::new(command_info, config);
    let instance = config.instance.value();
    if is_enrolled(services, config, instance, &telemetry)? {
        services.ui.info(format_args!(
            "This machine is already enrolled with {instance}."
        ));
        return Ok(ExitCode::Success);
    }

    let enrollment_token = sources
        .setting::<ApiKey, _>(Setting::new().variable(ENROLLMENT_TOKEN))?
        .value()
        .filter(|token| !token.expose().is_empty())
        .cloned()
        .ok_or_else(|| {
            Error::from(Cause::Unauthorized).context(format!(
                "Set {ENROLLMENT_TOKEN} to a service account token with the endpoints:enroll scope."
            ))
        })?;
    let machine_id = MachineId::current();
    let hostname =
        Hostname::current().map_or_else(|| UNKNOWN_HOSTNAME.to_owned(), |name| name.to_string());
    let call = EnrollMachine::new(
        machine_id.as_str(),
        hostname.clone(),
        OperatingSystem::current().id,
        env!("GGSHIELD_VERSION"),
    );
    let client = services
        .api_client(config, &telemetry)
        .token(enrollment_token.expose())
        .scopes(&[ApiTokenScope::EndpointsEnroll])
        .without_retries()
        .check()
        .map_err(|error| {
            if matches!(error.cause(), Cause::Unauthorized | Cause::MissingScopes(_)) {
                error.context(format!(
                    "{ENROLLMENT_TOKEN} must be a service account token with the \
                     endpoints:enroll scope."
                ))
            } else {
                error
            }
        })?
        .client;
    let enrollment = enroll(&client, &call)?;

    let info = TokenInfo {
        token_type: TokenType::MachineAccessToken,
        expire_at: enrollment.expire_at,
        workspace_id: UNKNOWN_WORKSPACE_ID,
        name: hostname,
        scopes: enrollment.scopes.iter().map(ToString::to_string).collect(),
    };
    let outcome = services
        .credential_store
        .store(instance, &enrollment.key, &info, Some(machine_id.as_str()))
        .map_err(|error| Error::from(error).context(TOKEN_NOT_SAVED))?;

    let machine_telemetry = telemetry.with_machine_id(machine_id.as_str());
    let details = services
        .api_client(config, &machine_telemetry)
        .token(&enrollment.key)
        .build()
        .and_then(|client| client.send(&RetrieveCurrentApiToken).map_err(Error::from));
    let outcome = match details {
        Ok(token) => {
            let info = TokenInfo {
                workspace_id: token.workspace_id.into(),
                name: token.name,
                ..info
            };
            services
                .credential_store
                .store(instance, &enrollment.key, &info, Some(machine_id.as_str()))
                .unwrap_or_else(|error| {
                    warn!(
                        "the name and workspace of the machine access token were not saved: {error}"
                    );
                    outcome
                })
        }
        Err(error) => {
            warn!("the name and workspace of the machine access token were not fetched: {error}");
            outcome
        }
    };

    if cfg!(target_os = "macos")
        && let StoreOutcome::MachineFile { reason, path } = &outcome
    {
        services.ui.warning(format_args!(
            "The machine access token is stored in clear text in {}, because {}.",
            path.display(),
            keychain_failure(reason)
        ));
    }
    match enrollment.expire_at {
        Some(date) => services.ui.info(format_args!(
            "This machine is enrolled with {instance}. Its token expires on {}.",
            date.format("%Y-%m-%d")
        )),
        None => services
            .ui
            .info(format_args!("This machine is enrolled with {instance}.")),
    }
    Ok(ExitCode::Success)
}

/// Returns whether this machine holds a machine access token that `instance`
/// accepts. A missing, unreadable, expired or rejected token, or a token that is not
/// bound to its machine ID, counts as not enrolled, so that the enrollment replaces it.
fn is_enrolled(
    services: &Services,
    config: &Config,
    instance: &DashboardUrl,
    telemetry: &Telemetry,
) -> Result<bool, Error> {
    let store = &services.credential_store;
    let managed_instance = store.managed_instance().unwrap_or_else(|error| {
        warn!("the machine access token of this machine was not read: {error}");
        None
    });
    if managed_instance.as_ref() != Some(instance) {
        return Ok(false);
    }
    let request = ReadRequest::default().with_interactive(false);
    let (token, machine_id) = match store.read(instance, &request) {
        Ok(Credential {
            token,
            source: Source::MachineOsStore { machine_id } | Source::MachineFile { machine_id },
        }) => (token, machine_id),
        Ok(_) => return Ok(false),
        Err(error) => {
            warn!("the machine access token of this machine was not read: {error}");
            return Ok(false);
        }
    };
    let telemetry = telemetry.clone().with_machine_id(&machine_id);
    match services
        .api_client(config, &telemetry)
        .token(&token)
        .check()
    {
        Ok(_) => Ok(true),
        Err(error) if matches!(error.cause(), Cause::Unauthorized | Cause::MachineMismatch) => {
            Ok(false)
        }
        Err(error) => {
            Err(error.context("ggshield could not check the machine access token of this machine."))
        }
    }
}

/// Sends `call` up to three times while another machine of the workspace is being
/// enrolled, after a random wait of two to six seconds. The API refuses such a call
/// before it creates a token, so a retry cannot enroll the machine twice.
fn enroll(client: &Client, call: &EnrollMachine) -> Result<MachineEnrollment, Error> {
    let mut attempt = 1;
    loop {
        match client.send(call) {
            Err(error) if attempt < ENROLLMENT_ATTEMPTS && is_enrollment_in_progress(&error) => {
                let jitter = RandomState::new().hash_one(attempt) % RETRY_JITTER_MILLIS;
                thread::sleep(RETRY_MIN_WAIT + Duration::from_millis(jitter));
                attempt += 1;
            }
            result => return result.map_err(enrollment_error),
        }
    }
}

/// Returns whether the API refused an enrollment because another machine of the
/// workspace is being enrolled.
fn is_enrollment_in_progress(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Api(api_error @ ApiError::Status { status: StatusCode::CONFLICT, .. })
            if api_error.code().is_some_and(|code| {
                code.parse() == Ok(MachineAccessTokenErrorCode::MachineEnrollmentInProgress)
            })
    )
}

/// Returns the error for a failed enrollment call. A 404 means the workspace has no
/// machine access tokens, and a 403 or 409 with a code is a refusal of this machine,
/// unless another machine of the workspace is being enrolled: the server is then busy.
/// A machine that is already enrolled does not hold its token, since the command
/// only enrolls a machine without a usable token.
fn enrollment_error(error: ClientError) -> Error {
    let ClientError::Api(api_error @ ApiError::Status { status, .. }) = &error else {
        return Cause::from(error).into();
    };
    let detail = api_error.detail().unwrap_or_default().into_owned();
    if is_enrollment_in_progress(&error) {
        let busy = ServerError::Status {
            status: status.as_u16(),
            detail: Some(detail),
        };
        return Error::from(Cause::ServerUnavailable(busy))
            .context("Another machine of the workspace is being enrolled.")
            .context("Run the command again later.");
    }
    match (*status, api_error.code()) {
        (StatusCode::NOT_FOUND, _) => Cause::MachineTokensUnavailable.into(),
        (StatusCode::CONFLICT, Some(code))
            if code.parse() == Ok(MachineAccessTokenErrorCode::MachineAlreadyEnrolled) =>
        {
            Error::from(Cause::MachineRefused(detail)).context(TOKEN_NOT_HELD)
        }
        (StatusCode::FORBIDDEN | StatusCode::CONFLICT, Some(_)) => {
            Error::from(Cause::MachineRefused(detail)).context("The machine was not enrolled.")
        }
        (StatusCode::UNAUTHORIZED, _) => Error::from(Cause::Unauthorized)
            .context(format!("The API rejected the token in {ENROLLMENT_TOKEN}.")),
        (StatusCode::FORBIDDEN, None) => Error::from(Cause::Unauthorized).context(format!(
            "The token in {ENROLLMENT_TOKEN} must be a service account token with the \
             endpoints:enroll scope."
        )),
        _ => Cause::from(error).into(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use gg_url::ApiUrl;
    use gitguardian_api::ApiConfig;
    use yare::parameterized;

    use super::*;
    use crate::exit_code::ExitCodePolicy;
    use crate::tls;

    const IN_PROGRESS: (u16, &str) = (
        409,
        r#"{"detail": "Another machine is being enrolled.", "code": "machine_enrollment_in_progress"}"#,
    );
    const ALREADY_ENROLLED: (u16, &str) = (
        409,
        r#"{"detail": "Already enrolled.", "code": "machine_already_enrolled"}"#,
    );

    /// Returns a client of a local API that answers the requests with `answers`, in
    /// order, and the count of requests it received.
    fn enrollment_api(answers: Vec<(u16, &'static str)>) -> (Client, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let api_url: ApiUrl = format!("http://{}", listener.local_addr().expect("address"))
            .parse()
            .expect("API URL");
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        thread::spawn(move || {
            for ((status, body), mut stream) in
                answers.into_iter().zip(listener.incoming().flatten())
            {
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut line = String::new();
                let mut length = 0;
                while reader.read_line(&mut line).is_ok_and(|read| read > 0) && line != "\r\n" {
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let _ = reader.read_exact(&mut vec![0; length]);
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let config = ApiConfig::with_api_url("token", &api_url).expect("config");
        let agent = tls::agent(false, None, Duration::from_secs(5)).expect("agent");
        (Client::with_agent(config, agent), requests)
    }

    fn call() -> EnrollMachine {
        EnrollMachine::new("machine", "host", "linux", "1.0.0")
    }

    /// GIVEN an API that answers that another machine is being enrolled
    /// WHEN the machine is enrolled
    /// THEN the request is sent three times, and the command exits as for an
    /// unavailable server.
    #[test]
    fn an_enrollment_in_progress_is_retried_then_fails_as_unavailable() {
        let (client, requests) = enrollment_api(vec![IN_PROGRESS; 4]);

        let error = enroll(&client, &call()).expect_err("enrollment in progress");

        assert_eq!(requests.load(Ordering::SeqCst), 3);
        let failure = ExitCodePolicy::default()
            .apply(Err(error))
            .expect_err("failure");
        assert_eq!(failure.code, ExitCode::ServerUnavailable);
    }

    /// GIVEN an API that answers that another machine is being enrolled, then that
    /// this machine is already enrolled
    /// WHEN the machine is enrolled
    /// THEN the second answer ends the enrollment as a refusal.
    #[test]
    fn a_refusal_after_an_enrollment_in_progress_is_not_retried() {
        let (client, requests) = enrollment_api(vec![IN_PROGRESS, ALREADY_ENROLLED, IN_PROGRESS]);

        let error = enroll(&client, &call()).expect_err("already enrolled");

        assert_eq!(requests.load(Ordering::SeqCst), 2);
        assert!(matches!(error.cause(), Cause::MachineRefused(_)));
    }

    /// GIVEN an answer of the API to an enrollment
    /// WHEN it is converted to an error
    /// THEN the exit code tells a workspace without machine tokens, a refused
    /// machine, a bad enrollment token and another failure apart.
    #[parameterized(
        no_access = { 404, r#"{"detail": "Not found."}"#, ExitCode::MachineTokensUnavailable },
        blocked = {
            403,
            r#"{"detail": "This machine is blocked.", "code": "machine_blocked"}"#,
            ExitCode::MachineRefused
        },
        already_enrolled = {
            409,
            r#"{"detail": "Already enrolled.", "code": "machine_already_enrolled"}"#,
            ExitCode::MachineRefused
        },
        in_progress = {
            409,
            r#"{"detail": "Another machine is being enrolled.", "code": "machine_enrollment_in_progress"}"#,
            ExitCode::ServerUnavailable
        },
        unknown_refusal = { 403, r#"{"code": "new_reason"}"#, ExitCode::MachineRefused },
        missing_scope = { 403, r#"{"detail": "Forbidden."}"#, ExitCode::AuthenticationFailure },
        invalid_token = { 401, r#"{"detail": "Invalid API key."}"#, ExitCode::AuthenticationFailure },
        conflict_without_code = { 409, r#"{"detail": "Conflict."}"#, ExitCode::GenericFailure },
        invalid_data = { 400, r#"{"detail": "Invalid data."}"#, ExitCode::GenericFailure },
        server_error = { 503, "", ExitCode::ServerUnavailable },
    )]
    fn an_enrollment_answer_decides_the_exit_code(status: u16, body: &str, expected: ExitCode) {
        let answer = ClientError::Api(ApiError::Status {
            status: StatusCode::from_u16(status).expect("status"),
            detail: body.to_owned(),
        });

        let error = enrollment_error(answer);

        let failure = ExitCodePolicy::default()
            .apply(Err(error))
            .expect_err("failure");

        assert_eq!(failure.code, expected);
    }
}
