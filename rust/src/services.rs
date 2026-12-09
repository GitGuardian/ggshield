use std::borrow::Cow;
use std::panic::resume_unwind;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use gg_credential_store::{
    Cause as StoreCause, Credential, CredentialStore, ReadRequest, SkipReason, Source,
};
use gg_fs::locations::{Dir, Locations};
use gg_url::{ApiUrl, DashboardUrl};
use gitguardian_api::ApiConfig;
use gitguardian_api::api::v1::api_token::RetrieveCurrentApiToken;
use gitguardian_api::api::v1::metadata::RetrieveMetadata;
use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use gitguardian_api::versions::WithVersions;
use gitguardian_client::ureq::Client;
use gitguardian_client::{Error as ClientError, RetryPolicy};
use tracing::warn;
use ureq::Agent;

use crate::auth_check_cache::{AuthCheck, AuthCheckCache};
use crate::config::Config;
use crate::error::{Cause, Error};
use crate::subcommands::secret::scan::ai_hook::ApiError as ServerError;
use crate::telemetry::Telemetry;
use crate::tls;
use crate::ui::Ui;

/// The handles that the commands of the process share.
pub struct Services {
    /// The HTTP agent.
    pub agent: Agent,
    /// The store of the GitGuardian tokens.
    pub credential_store: CredentialStore,
    /// The cache of the checks of tokens. `None` if the cache directory of ggshield
    /// cannot be found.
    auth_check_cache: Option<AuthCheckCache>,
    /// The messages and the progress shown to the person who runs the command.
    pub ui: Ui,
}

/// A client of the GitGuardian API, with the instance and the token it uses.
pub struct ApiClient {
    /// The client.
    pub client: Client,
    /// The URL of the instance's API.
    pub api_url: ApiUrl,
    /// The token the client sends.
    pub token: String,
    /// What the check of the token found: the scopes of the token, the version of
    /// the secrets engine and what the instance reports about itself.
    pub check: AuthCheck,
}

impl Services {
    /// Returns the services for `config`, with `ui` for the messages and the progress.
    pub fn new(config: &Config, ui: Ui) -> Result<Self, Error> {
        let ca_bundle = config.ca_bundle.value().map(PathBuf::as_path);
        let insecure = *config.insecure.value();
        if insecure && ca_bundle.is_none() {
            ui.warning(
                "SSL verification is disabled. Your connection to the GitGuardian API is NOT \
                 encrypted and is vulnerable to man-in-the-middle attacks. Traffic, including \
                 API keys and scan results, can be intercepted and modified.",
            );
            ui.warning(
                "To securely use self-signed certificates, disable this option and install \
                 your certificate in your system's trust store. See: \
                 https://docs.gitguardian.com/ggshield-docs/configuration#support-for-self-signed-certificates",
            );
        }
        let cache_directory = Locations::current()
            .dir(Dir::Cache)
            .inspect_err(|error| warn!("no cache is used: {error}"))
            .ok();
        Ok(Self {
            agent: tls::agent(insecure, ca_bundle, config.api_timeout.value().duration())?,
            credential_store: CredentialStore::new()?,
            auth_check_cache: cache_directory.as_deref().map(AuthCheckCache::new),
            ui,
        })
    }

    /// Returns a client for the instance of `config`, with a token that has
    /// `required_scopes`. The token is `token_override` if given, or else the token of
    /// the user, from the credential store or `GITGUARDIAN_API_KEY`. The client sends
    /// `telemetry` with every request and retries a failed request up to five times.
    /// Fails if no token is available, the API rejects it, a scope is missing or the
    /// metadata of the instance cannot be fetched.
    ///
    /// A successful check of the user's token is kept for five minutes, with the
    /// metadata of the instance. While it is valid, the API is not asked again.
    /// Otherwise the token and the metadata are requested at the same time. A
    /// `token_override` token is checked on every call, and its check is not kept.
    pub fn api_client(
        &self,
        config: &Config,
        token_override: Option<&str>,
        required_scopes: &[ApiTokenScope],
        telemetry: &Telemetry,
    ) -> Result<ApiClient, Error> {
        let instance = config.instance.value();
        let (token, telemetry) = match token_override {
            Some(token) => (token.to_owned(), telemetry.clone()),
            None => {
                let mut read_request = ReadRequest::default()
                    .with_required_scopes(required_scopes.iter().map(ToString::to_string));
                if let Some(explicit_token) = config.api_key.value() {
                    read_request = read_request.with_explicit_token(explicit_token.expose());
                }
                let credential = self.read_token(config, &read_request)?;
                let telemetry = match &credential.source {
                    Source::MachineOsStore { machine_id } | Source::MachineFile { machine_id } => {
                        telemetry.clone().with_machine_id(machine_id)
                    }
                    _ => telemetry.clone(),
                };
                (credential.token, telemetry)
            }
        };
        let api_url = ApiUrl::from(instance.clone());
        let client = self.client(config, &token, &telemetry)?;

        let cache_key = api_url.to_string();
        let auth_check_cache = self
            .auth_check_cache
            .as_ref()
            .filter(|_| token_override.is_none());
        let cached = auth_check_cache.and_then(|cache| cache.load(&cache_key, &token));
        let required: Vec<String> = required_scopes.iter().map(ToString::to_string).collect();
        if let Some(check) = &cached
            && (required.is_empty()
                || check
                    .scopes
                    .as_ref()
                    .is_some_and(|scopes| required.iter().all(|scope| scopes.contains(scope))))
        {
            return Ok(ApiClient {
                client,
                api_url,
                token,
                check: check.clone(),
            });
        }

        let token_call = WithVersions(RetrieveCurrentApiToken);
        let (token_response, metadata) = match &cached {
            Some(_) => (client.send(&token_call), None),
            None => thread::scope(|scope| {
                let metadata = scope.spawn(|| client.send(&RetrieveMetadata));
                let token_response = client.send(&token_call);
                let metadata = metadata.join().unwrap_or_else(|panic| resume_unwind(panic));
                (token_response, Some(metadata))
            }),
        };
        let metadata = metadata.transpose().map_err(|error| {
            let error = Error::from(error);
            match error.is_unauthorized() {
                true => error.context("Invalid GitGuardian API key."),
                false => error,
            }
        })?;
        let (current_token, versions) = token_response?;
        let current_token = current_token.map_err(|error| {
            let error = Error::from(ClientError::Api(error));
            match error.is_unauthorized() {
                true => error.context("Invalid GitGuardian API key."),
                false => error,
            }
        })?;
        let missing_scopes: Vec<ApiTokenScope> = required_scopes
            .iter()
            .filter(|scope| !current_token.scopes.contains(scope))
            .cloned()
            .collect();
        if !missing_scopes.is_empty() {
            return Err(Cause::MissingScopes(missing_scopes).into());
        }

        let instance_check = cached.or_else(|| metadata.as_ref().map(AuthCheck::from));
        let mut scopes: Vec<String> = current_token
            .scopes
            .iter()
            .map(ToString::to_string)
            .collect();
        scopes.sort();
        let check = AuthCheck {
            scopes: Some(scopes),
            secrets_engine_version: versions.secrets_engine_version,
            ..instance_check.unwrap_or_default()
        };
        if let Some(cache) = auth_check_cache {
            cache.store(&cache_key, &token, &check);
        }

        Ok(ApiClient {
            client,
            api_url,
            token,
            check,
        })
    }

    /// Returns the token that `request` asks for, for the instance of `config`.
    /// Without a token, or with an expired one, the error tells how to get one.
    pub fn read_token(&self, config: &Config, request: &ReadRequest) -> Result<Credential, Error> {
        let instance = config.instance.value();
        self.credential_store
            .read(instance, request)
            .map_err(|error| match error.cause() {
                StoreCause::NoToken => missing_api_key(instance, None),
                StoreCause::MachineTokenSkipped(reason) => missing_api_key(instance, Some(reason)),
                StoreCause::Expired(_) => authentication_expired(instance),
                _ => Error::from(error),
            })
    }

    /// Returns a client for the instance of `config` that sends `token` and the
    /// headers of `telemetry`, without checking the token. The client retries a failed
    /// request up to five times.
    pub fn client(
        &self,
        config: &Config,
        token: &str,
        telemetry: &Telemetry,
    ) -> Result<Client, Error> {
        self.client_for(config.instance.value(), token, telemetry)
    }

    /// Returns a client for `instance`, which the command resolved itself, that
    /// sends `token` and the headers of `telemetry`, without checking the token.
    /// The client retries a failed request up to five times.
    pub fn client_for(
        &self,
        instance: &DashboardUrl,
        token: &str,
        telemetry: &Telemetry,
    ) -> Result<Client, Error> {
        let api_url = ApiUrl::from(instance.clone());
        let mut api_config = ApiConfig::with_api_url(token, &api_url)
            .map_err(|error| Error::from(Cause::InvalidSetting(Box::new(error))))?;
        api_config.headers_mut().extend(telemetry.headers());
        let retry_policy = RetryPolicy::new(5)
            .with_initial_backoff(Duration::from_secs(1))
            .with_max_backoff(Duration::from_secs(8))
            .with_max_jitter(Duration::from_millis(500));
        Ok(Client::with_agent(api_config, self.agent.clone()).with_retry_policy(retry_policy))
    }

    /// Removes the stored check of the token, so that the next command asks the API
    /// again. Called when the API rejected the token.
    pub fn invalidate_auth_check(&self) {
        if let Some(cache) = &self.auth_check_cache {
            cache.invalidate();
        }
    }
}

/// The command that logs in to `instance`.
fn login_command(instance: &DashboardUrl) -> String {
    if *instance == DashboardUrl::default() {
        "ggshield auth login".to_owned()
    } else {
        format!("ggshield auth login --instance {instance}")
    }
}

/// The error for an instance without a token, with how to get one. When a machine
/// token was skipped, the error first says why.
fn missing_api_key(instance: &DashboardUrl, skipped: Option<&SkipReason>) -> Error {
    let mut error = Error::from(Cause::MissingApiKey);
    if let Some(reason) = skipped {
        error = error.context(format!("The machine token was not used: {reason}."));
    }
    error
        .context(format!(
            "To get one, authenticate to your dashboard by running: {}",
            login_command(instance)
        ))
        .context("Alternatively, set the GITGUARDIAN_API_KEY environment variable.")
        .context(
            "Read the following documentation for more information: \
             https://docs.gitguardian.com/ggshield-docs/reference/auth/login",
        )
}

/// The error for an instance whose token has expired, with how to get a new one.
fn authentication_expired(instance: &DashboardUrl) -> Error {
    Error::from(Cause::AuthenticationExpired(instance.clone())).context(format!(
        "To get a new token, run: {}",
        login_command(instance)
    ))
}

impl From<ClientError> for Cause {
    /// Returns the cause of a failed API call. A 401 is `Unauthorized`. A 5xx status
    /// or a request that got no response is `ServerUnavailable`.
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Api(ApiError::Status {
                status: StatusCode::UNAUTHORIZED,
                ..
            }) => Cause::Unauthorized,
            ClientError::Api(ref api_error @ ApiError::Status { status, .. })
                if status.is_server_error() =>
            {
                Cause::ServerUnavailable(ServerError::Status {
                    status: status.as_u16(),
                    detail: api_error.detail().map(Cow::into_owned),
                })
            }
            ClientError::Ureq(error) => Cause::ServerUnavailable(ServerError::Transport(error)),
            error => Cause::ApiClient(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_utils::status_error;

    const DETAIL: &str = r#"{"detail": "message"}"#;

    /// GIVEN the SaaS instance and a self-hosted one
    /// WHEN the error for an expired token is built
    /// THEN it names the instance, and tells how to log in to it again.
    #[test]
    fn an_expired_token_tells_how_to_log_in_again() {
        let self_hosted: DashboardUrl = "https://gg.example.com".parse().expect("URL");

        let saas = authentication_expired(&DashboardUrl::default());
        let other = authentication_expired(&self_hosted);

        assert_eq!(
            saas.to_string(),
            "instance 'https://dashboard.gitguardian.com' authentication expired, please \
             authenticate again\n  To get a new token, run: ggshield auth login"
        );
        assert_eq!(
            other.to_string(),
            "instance 'https://gg.example.com' authentication expired, please authenticate \
             again\n  To get a new token, run: ggshield auth login --instance \
             https://gg.example.com"
        );
    }

    /// GIVEN a self-hosted instance, and a machine token that belongs to the SaaS
    /// WHEN the error for a missing token is built
    /// THEN it says why the machine token was not used, then how to log in.
    #[test]
    fn a_skipped_machine_token_tells_why_and_how_to_log_in() {
        let instance: DashboardUrl = "https://gg.example.com".parse().expect("URL");
        let reason = SkipReason::OtherInstance("https://dashboard.gitguardian.com".into());

        let error = missing_api_key(&instance, Some(&reason));

        assert_eq!(
            error.context_lines()[..2],
            [
                "The machine token was not used: the machine token belongs to \
                 https://dashboard.gitguardian.com."
                    .to_owned(),
                "To get one, authenticate to your dashboard by running: ggshield auth login \
                 --instance https://gg.example.com"
                    .to_owned(),
            ]
        );
    }

    /// GIVEN errors of the API client
    /// WHEN they are converted to causes
    /// THEN a 401 is unauthorized, a 5xx status and a failed request are an
    /// unavailable server, and another status stays an API client error.
    #[test]
    fn client_errors_become_distinct_causes() {
        assert!(matches!(
            Cause::from(status_error(401, DETAIL)),
            Cause::Unauthorized
        ));
        assert!(matches!(
            Cause::from(status_error(502, DETAIL)),
            Cause::ServerUnavailable(ServerError::Status { status: 502, detail: Some(detail) })
                if detail == "message"
        ));
        assert!(matches!(
            Cause::from(ClientError::Ureq(ureq::Error::ConnectionFailed)),
            Cause::ServerUnavailable(ServerError::Transport(_))
        ));
        assert!(matches!(
            Cause::from(status_error(403, DETAIL)),
            Cause::ApiClient(_)
        ));
    }
}
