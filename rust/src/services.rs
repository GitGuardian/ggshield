use std::borrow::Cow;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use gg_credential_store::{Cause as TokenStoreCause, CredentialStore, ReadRequest};
use gg_fs::locations::{Dir, Locations};
use gg_url::ApiUrl;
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
use crate::scan_pipeline::{ScanCache, ScanLimits};
use crate::subcommands::secret::scan::ai_hook::ApiError as ServerError;
use crate::telemetry::Telemetry;
use crate::tls;
use crate::ui::Ui;

/// How long an entry of the scan cache stays fresh.
const SCAN_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

/// The handles that the commands of the process share.
pub struct Services {
    /// The HTTP agent.
    pub agent: Agent,
    /// The store of the GitGuardian tokens.
    pub credential_store: CredentialStore,
    /// The cache of the checks of tokens. `None` if the cache directory of ggshield
    /// cannot be found.
    auth_check_cache: Option<AuthCheckCache>,
    /// The cache of scan results. `None` if the cache directory of ggshield cannot be
    /// found.
    #[expect(dead_code)]
    pub scan_cache: Option<ScanCache>,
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
    /// The version of the secrets engine that the API reported, if it did.
    pub secrets_engine_version: Option<String>,
    /// The limits of the instance for scan requests.
    pub limits: ScanLimits,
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
            scan_cache: cache_directory
                .as_deref()
                .map(|directory| ScanCache::new(directory, SCAN_CACHE_TTL)),
            ui,
        })
    }

    /// Returns a client for the instance of `config`, with a token that has
    /// `required_scopes`. The client sends `telemetry` with every request and
    /// retries a failed request up to five times.
    /// Fails if no token is available, the API rejects it or a scope is missing.
    ///
    /// A successful check of the token is kept for five minutes, with the limits of
    /// the instance. While it is valid, the API is not asked again. Otherwise the
    /// token and the limits are requested at the same time.
    pub fn api_client(
        &self,
        config: &Config,
        required_scopes: &[ApiTokenScope],
        telemetry: &Telemetry,
    ) -> Result<ApiClient, Error> {
        let instance = config.instance.value();
        let mut read_request = ReadRequest::default()
            .with_required_scopes(required_scopes.iter().map(ToString::to_string));
        if let Some(explicit_token) = config.api_key.value() {
            read_request = read_request.with_explicit_token(explicit_token.expose());
        }
        let credential = self
            .credential_store
            .read(instance, &read_request)
            .map_err(|error| {
                let no_token = matches!(
                    error.cause(),
                    TokenStoreCause::NoToken | TokenStoreCause::MachineTokenSkipped(_)
                );
                let error = Error::from(error);
                match no_token {
                    true => error
                        .context("A GitGuardian API key is needed to use ggshield.")
                        .context(
                            "To get one, run `ggshield auth login`, or set the \
                             GITGUARDIAN_API_KEY environment variable.",
                        ),
                    false => error,
                }
            })?;

        let api_url = ApiUrl::from(instance.clone());
        let mut api_config = ApiConfig::with_api_url(&credential.token, &api_url)
            .map_err(|error| Error::from(Cause::InvalidSetting(Box::new(error))))?;
        api_config.headers_mut().extend(telemetry.headers());
        let retry_policy = RetryPolicy::new(5)
            .with_initial_backoff(Duration::from_secs(1))
            .with_max_backoff(Duration::from_secs(8))
            .with_max_jitter(Duration::from_millis(500));
        let client =
            Client::with_agent(api_config, self.agent.clone()).with_retry_policy(retry_policy);

        let cache_key = api_url.to_string();
        let cached = self
            .auth_check_cache
            .as_ref()
            .and_then(|cache| cache.load(&cache_key, &credential.token));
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
                token: credential.token,
                secrets_engine_version: check.secrets_engine_version.clone(),
                limits: check.limits(),
            });
        }

        let token_call = WithVersions(RetrieveCurrentApiToken);
        let (token_response, metadata) = match &cached {
            Some(_) => (client.send(&token_call), None),
            None => thread::scope(|scope| {
                let metadata = scope.spawn(|| client.send(&RetrieveMetadata));
                let token_response = client.send(&token_call);
                (token_response, metadata.join().ok())
            }),
        };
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

        let instance_check = cached.or_else(|| {
            metadata?
                .inspect_err(|error| warn!("the scan limits could not be fetched: {error}"))
                .ok()
                .map(|metadata| AuthCheck::from(&metadata))
        });
        let mut scopes: Vec<String> = current_token
            .scopes
            .iter()
            .map(ToString::to_string)
            .collect();
        scopes.sort();
        let check = instance_check.map(|check| AuthCheck {
            scopes: Some(scopes),
            secrets_engine_version: versions.secrets_engine_version.clone(),
            ..check
        });
        if let Some((cache, check)) = self.auth_check_cache.as_ref().zip(check.as_ref()) {
            cache.store(&cache_key, &credential.token, check);
        }

        Ok(ApiClient {
            client,
            api_url,
            token: credential.token,
            secrets_engine_version: versions.secrets_engine_version,
            limits: check
                .as_ref()
                .map_or_else(ScanLimits::default, AuthCheck::limits),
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
