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

use crate::cache::CacheKey;
use crate::cache::auth_check::{AuthCheck, AuthCheckCache};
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

    /// Starts a client of the GitGuardian API for the instance of `config`. Every
    /// request of the client carries the headers of `telemetry`.
    pub fn api_client<'a>(
        &'a self,
        config: &'a Config,
        telemetry: &'a Telemetry,
    ) -> ApiClientBuilder<'a> {
        ApiClientBuilder {
            services: self,
            config,
            instance: config.instance.value(),
            telemetry,
            token: None,
            required_scopes: &[],
            retry_policy: retry_policy(),
            check_retry_policy: retry_policy(),
            follow_redirects: true,
        }
    }

    /// Fails as `api_client` does if no token is available for the instance of
    /// `config`, without a request to the API.
    pub fn require_token(&self, config: &Config) -> Result<(), Error> {
        let mut request = ReadRequest::default();
        if let Some(explicit_token) = config.api_key.value() {
            request = request.with_explicit_token(explicit_token.expose());
        }
        self.read_token(config.instance.value(), &request)
            .map(|_| ())
    }

    /// Returns `GITGUARDIAN_API_KEY`, or else the token of the user for the instance
    /// of `config`. The machine token is not read.
    pub fn read_user_token(&self, config: &Config) -> Result<Credential, Error> {
        match config.api_key.value() {
            Some(api_key) => Ok(Credential {
                token: api_key.expose().to_owned(),
                source: Source::Explicit,
            }),
            None => {
                let request = ReadRequest::default().with_skip_machine_token(true);
                self.read_token(config.instance.value(), &request)
            }
        }
    }

    /// Returns the token that `request` asks for, for `instance`. Without a token,
    /// or with an expired one, the error tells how to get one.
    pub fn read_token(
        &self,
        instance: &DashboardUrl,
        request: &ReadRequest,
    ) -> Result<Credential, Error> {
        self.credential_store
            .read(instance, request)
            .map_err(|error| match error.cause() {
                StoreCause::NoToken => missing_api_key(instance, None),
                StoreCause::MachineTokenSkipped(reason) => missing_api_key(instance, Some(reason)),
                StoreCause::Expired(_) => authentication_expired(instance),
                _ => Error::from(error),
            })
    }

    /// Removes the stored check of the token, so that the next command asks the API
    /// again. Called when the API rejected the token.
    pub fn invalidate_auth_check(&self) {
        if let Some(cache) = &self.auth_check_cache {
            cache.invalidate();
        }
    }
}

/// Builds a client of the GitGuardian API. By default the client sends the token of
/// the user, from the credential store or `GITGUARDIAN_API_KEY`, and retries a failed
/// request up to five times.
#[must_use]
pub struct ApiClientBuilder<'a> {
    services: &'a Services,
    config: &'a Config,
    instance: &'a DashboardUrl,
    telemetry: &'a Telemetry,
    token: Option<&'a str>,
    required_scopes: &'a [ApiTokenScope],
    retry_policy: RetryPolicy,
    /// The retry policy of the requests that check the token.
    check_retry_policy: RetryPolicy,
    follow_redirects: bool,
}

impl<'a> ApiClientBuilder<'a> {
    /// Talks to `instance`, which the command resolved itself, instead of the
    /// instance of the config.
    pub fn instance(mut self, instance: &'a DashboardUrl) -> Self {
        self.instance = instance;
        self
    }

    /// Sends `token`, a token that the command already has, instead of the token of
    /// the user. A check of this token is never cached.
    pub fn token(mut self, token: &'a str) -> Self {
        self.token = Some(token);
        self
    }

    /// Requires a token that grants `scopes`. The credential store skips a machine
    /// token without them, and the check fails if the token lacks one.
    pub fn scopes(mut self, scopes: &'a [ApiTokenScope]) -> Self {
        self.required_scopes = scopes;
        self
    }

    /// Sends each request of the client once, for a call that must not reach the API
    /// twice. The check of the token still retries.
    pub fn without_retries(mut self) -> Self {
        self.retry_policy = RetryPolicy::new(0);
        self
    }

    /// Retries a request once and at once after a 502, 503 or 504 status or a
    /// failed connection, the requests that check the token included, for a command
    /// that has little time to answer.
    pub fn single_retry(mut self) -> Self {
        let policy = RetryPolicy::new(1).with_statuses([
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ]);
        self.retry_policy = policy.clone();
        self.check_retry_policy = policy;
        self
    }

    /// Returns a redirect as a response instead of following it.
    pub fn without_redirects(mut self) -> Self {
        self.follow_redirects = false;
        self
    }

    /// Also retries a POST after a timeout during the wait for the response, for a call
    /// that the API accepts again. No retry starts once `max_elapsed` has passed since
    /// the first attempt.
    pub fn repeatable_posts_for(mut self, max_elapsed: Duration) -> Self {
        self.retry_policy = self
            .retry_policy
            .with_repeatable_posts()
            .with_max_elapsed(max_elapsed);
        self
    }

    /// Returns the client without checking the token.
    pub fn build(self) -> Result<Client, Error> {
        let (client, _) = self.client()?;
        Ok(client.with_retry_policy(self.retry_policy))
    }

    /// Returns the client after checking its token. Fails if the API rejects the
    /// token, a required scope is missing or the metadata of the instance cannot be
    /// fetched. A successful check of the user's token is kept for five minutes,
    /// with the metadata of the instance.
    pub fn check(self) -> Result<ApiClient, Error> {
        self.deferred_check()?.run()
    }

    /// Reads the token and returns the check of the token, to run later, in
    /// another thread if needed. Fails if no token is available.
    pub fn deferred_check(self) -> Result<TokenCheck, Error> {
        let (client, token) = self.client()?;
        Ok(TokenCheck {
            client,
            token,
            api_url: ApiUrl::from(self.instance.clone()),
            required_scopes: self.required_scopes.to_vec(),
            auth_check_cache: self
                .services
                .auth_check_cache
                .clone()
                .filter(|_| self.token.is_none()),
            retry_policy: self.retry_policy,
        })
    }

    /// Returns a client with the retry policy of the check, and the token it sends. The
    /// headers of a machine token from the credential store carry its machine ID.
    fn client(&self) -> Result<(Client, String), Error> {
        let (token, telemetry) = match self.token {
            Some(token) => (token.to_owned(), self.telemetry.clone()),
            None => {
                let mut read_request = ReadRequest::default()
                    .with_required_scopes(self.required_scopes.iter().map(ToString::to_string));
                if let Some(explicit_token) = self.config.api_key.value() {
                    read_request = read_request.with_explicit_token(explicit_token.expose());
                }
                let credential = self.services.read_token(self.instance, &read_request)?;
                let telemetry = match &credential.source {
                    Source::MachineOsStore { machine_id } | Source::MachineFile { machine_id } => {
                        self.telemetry.clone().with_machine_id(machine_id)
                    }
                    _ => self.telemetry.clone(),
                };
                (credential.token, telemetry)
            }
        };
        let api_url = ApiUrl::from(self.instance.clone());
        let mut api_config = ApiConfig::with_api_url(&token, &api_url)
            .map_err(|error| Error::from(Cause::InvalidSetting(Box::new(error))))?;
        api_config.headers_mut().extend(telemetry.headers());
        let agent = match self.follow_redirects {
            true => self.services.agent.clone(),
            false => tls::agent_without_redirects(
                *self.config.insecure.value(),
                self.config.ca_bundle.value().map(PathBuf::as_path),
                self.config.api_timeout.value().duration(),
            )?,
        };
        let client = Client::with_agent(api_config, agent)
            .with_retry_policy(self.check_retry_policy.clone());
        Ok((client, token))
    }
}

/// A check of a token, with the client that sends the check requests. It owns
/// what it needs, so that it can run in another thread.
#[must_use]
pub struct TokenCheck {
    client: Client,
    token: String,
    api_url: ApiUrl,
    required_scopes: Vec<ApiTokenScope>,
    /// The cache of the checks. `None` for a token that the command already has.
    auth_check_cache: Option<AuthCheckCache>,
    /// The retry policy of the client returned after the check.
    retry_policy: RetryPolicy,
}

impl TokenCheck {
    /// Checks the token and returns the client. Fails if the API rejects the
    /// token, a required scope is missing or the metadata of the instance cannot be
    /// fetched.
    ///
    /// A successful check of the user's token is kept for five minutes, with the
    /// metadata of the instance. While it is valid, the API is not asked again.
    /// Panics if the request for the metadata panics.
    pub fn run(self) -> Result<ApiClient, Error> {
        let Self {
            client,
            token,
            api_url,
            required_scopes,
            auth_check_cache,
            retry_policy,
        } = self;

        let cache_key = CacheKey::new(&[&api_url.to_string(), &token]);
        let auth_check_cache = auth_check_cache.as_ref();
        let cached = auth_check_cache.and_then(|cache| cache.load(&cache_key));
        let required: Vec<String> = required_scopes.iter().map(ToString::to_string).collect();
        if let Some(check) = &cached
            && (required.is_empty()
                || check
                    .scopes
                    .as_ref()
                    .is_some_and(|scopes| required.iter().all(|scope| scopes.contains(scope))))
        {
            return Ok(ApiClient {
                client: client.with_retry_policy(retry_policy),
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
        let metadata = metadata.transpose().map_err(metadata_failure)?;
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
            .filter(|scope| !current_token.scopes.contains(*scope))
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
            cache.store(&cache_key, &check);
        }

        Ok(ApiClient {
            client: client.with_retry_policy(retry_policy),
            api_url,
            token,
            check,
        })
    }
}

/// The message of the API when it refuses a machine token because the token is not
/// bound to the machine ID sent with it.
pub const MACHINE_MISMATCH_DETAIL: &str = "This token is not allowed to act for this machine.";

/// The default retry policy: up to five retries, with a backoff from one to eight
/// seconds.
fn retry_policy() -> RetryPolicy {
    RetryPolicy::new(5)
        .with_initial_backoff(Duration::from_secs(1))
        .with_max_backoff(Duration::from_secs(8))
        .with_max_jitter(Duration::from_millis(500))
}
/// The command that logs in to `instance`.
pub fn login_command(instance: &DashboardUrl) -> String {
    if *instance == DashboardUrl::default() {
        "ggshield auth login".to_owned()
    } else {
        format!("ggshield auth login --instance {instance}")
    }
}

/// Returns the error of a failed request for the metadata of the instance. An
/// answer that is not the metadata, such as the page of a proxy, means that the
/// instance URL is wrong.
fn metadata_failure(error: ClientError) -> Error {
    let error = Error::from(error);
    match error.cause() {
        Cause::Unauthorized => error.context("Invalid GitGuardian API key."),
        Cause::ServerUnavailable(_) => error,
        _ => error.context("GitGuardian server is not responding as expected."),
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
    /// Returns the cause of a failed API call. A 401 is `Unauthorized`. A 403 for a
    /// machine token that is not bound to its machine ID is `MachineMismatch`. A 5xx
    /// status or a request that got no response is `ServerUnavailable`.
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Api(ApiError::Status {
                status: StatusCode::UNAUTHORIZED,
                ..
            }) => Cause::Unauthorized,
            ClientError::Api(
                ref api_error @ ApiError::Status {
                    status: StatusCode::FORBIDDEN,
                    ..
                },
            ) if api_error.detail().as_deref() == Some(MACHINE_MISMATCH_DETAIL) => {
                Cause::MachineMismatch
            }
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
    /// unavailable server, a 403 for a token that is not bound to its machine ID is a
    /// machine mismatch, and another status stays an API client error.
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
        assert!(matches!(
            Cause::from(status_error(
                403,
                r#"{"detail": "This token is not allowed to act for this machine."}"#
            )),
            Cause::MachineMismatch
        ));
    }
}
