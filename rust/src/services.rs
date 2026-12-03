use std::borrow::Cow;
use std::path::PathBuf;
use std::time::Duration;

use bytes::Bytes;
use gg_credential_store::{CredentialStore, ReadRequest};
use gg_fs::locations::{Dir, Locations};
use gg_url::ApiUrl;
use gitguardian_api::api::v1::api_token::RetrieveCurrentApiToken;
use gitguardian_api::error::{ApiError, BuildError};
use gitguardian_api::http::header::USER_AGENT;
use gitguardian_api::http::{HeaderValue, Request, Response, StatusCode};
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use gitguardian_api::{ApiCall, ApiConfig};
use gitguardian_client::ureq::Client;
use gitguardian_client::{Error as ClientError, RetryPolicy};
use ureq::Agent;

use crate::config::Config;
use crate::error::{Cause, Error};
use crate::scan_pipeline::ScanCache;
use crate::subcommands::secret::scan::ai_hook::ApiError as ServerError;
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
    /// The cache of scan results. `None` if the cache directory of ggshield cannot be
    /// found.
    #[expect(dead_code)]
    pub scan_cache: Option<ScanCache>,
    /// The messages and the progress shown to the person who runs the command.
    #[expect(dead_code)]
    pub ui: Ui,
}

/// A client of the GitGuardian API, with the instance and the token it uses.
#[expect(dead_code)]
pub struct ApiClient {
    /// The client.
    pub client: Client,
    /// The URL of the instance's API.
    pub api_url: ApiUrl,
    /// The token the client sends.
    pub token: String,
    /// The version of the secrets engine that the API reported, if it did.
    pub secrets_engine_version: Option<String>,
}

impl Services {
    /// Returns the services for `config`.
    pub fn new(config: &Config) -> Result<Self, Error> {
        let ca_bundle = config.ca_bundle.value().map(PathBuf::as_path);
        let scan_cache = Locations::current()
            .dir(Dir::Cache)
            .ok()
            .map(|directory| ScanCache::new(&directory, SCAN_CACHE_TTL));
        Ok(Self {
            agent: tls::agent(
                *config.insecure.value(),
                ca_bundle,
                config.api_timeout.value().duration(),
            )?,
            credential_store: CredentialStore::new()?,
            scan_cache,
            ui: Ui::new(*config.verbosity.value()),
        })
    }

    /// Returns a client for the instance of `config`, with a token that has
    /// `required_scopes`. The client retries a failed request up to five times.
    /// Fails if no token is available, the API rejects it or a scope is missing.
    #[expect(dead_code)]
    pub fn api_client(
        &self,
        config: &Config,
        required_scopes: &[ApiTokenScope],
    ) -> Result<ApiClient, Error> {
        let instance = config.instance.value();
        let mut read_request = ReadRequest::default()
            .with_required_scopes(required_scopes.iter().map(ToString::to_string));
        if let Some(explicit_token) = config.api_key.value() {
            read_request = read_request.with_explicit_token(explicit_token.expose());
        }
        let credential = self.credential_store.read(instance, &read_request)?;

        let api_url = ApiUrl::from(instance.clone());
        let mut api_config = ApiConfig::with_api_url(&credential.token, &api_url)
            .map_err(|error| Error::from(Cause::InvalidSetting(Box::new(error))))?;
        let user_agent = match config.user_agent.value() {
            Some(integration) => format!("ggshield/{} {integration}", env!("GGSHIELD_VERSION")),
            None => format!("ggshield/{}", env!("GGSHIELD_VERSION")),
        };
        // TODO: add the name of the operating system, from the separate crate for the
        // platform and the machine identity.
        if let Ok(user_agent) = HeaderValue::try_from(user_agent) {
            api_config.headers_mut().insert(USER_AGENT, user_agent);
        }
        let retry_policy = RetryPolicy::new(5)
            .with_initial_backoff(Duration::from_secs(1))
            .with_max_backoff(Duration::from_secs(8))
            .with_max_jitter(Duration::from_millis(500));
        let client =
            Client::with_agent(api_config, self.agent.clone()).with_retry_policy(retry_policy);

        let (current_token, secrets_engine_version) =
            client.send(&WithEngineVersion(RetrieveCurrentApiToken))?;
        let missing_scopes: Vec<ApiTokenScope> = required_scopes
            .iter()
            .filter(|scope| !current_token.scopes.contains(scope))
            .cloned()
            .collect();
        if !missing_scopes.is_empty() {
            return Err(Cause::MissingScopes(missing_scopes).into());
        }

        Ok(ApiClient {
            client,
            api_url,
            token: credential.token,
            secrets_engine_version,
        })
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

/// An API call that also returns the version of the secrets engine that the API
/// reports in the `X-Secrets-Engine-Version` header.
struct WithEngineVersion<C>(C);

impl<C: ApiCall> ApiCall for WithEngineVersion<C> {
    type Output = (C::Output, Option<String>);

    fn build(&self, config: &ApiConfig) -> Result<Request<Bytes>, BuildError> {
        self.0.build(config)
    }

    fn parse(&self, response: Response<Bytes>) -> Result<Self::Output, ApiError> {
        let version = response
            .headers()
            .get("x-secrets-engine-version")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Ok((self.0.parse(response)?, version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_error(status: StatusCode) -> ClientError {
        ClientError::Api(ApiError::Status {
            status,
            detail: r#"{"detail": "message"}"#.into(),
        })
    }

    /// GIVEN errors of the API client
    /// WHEN they are converted to causes
    /// THEN a 401 is unauthorized, a 5xx status and a failed request are an
    /// unavailable server, and another status stays an API client error.
    #[test]
    fn client_errors_become_distinct_causes() {
        assert!(matches!(
            Cause::from(status_error(StatusCode::UNAUTHORIZED)),
            Cause::Unauthorized
        ));
        assert!(matches!(
            Cause::from(status_error(StatusCode::BAD_GATEWAY)),
            Cause::ServerUnavailable(ServerError::Status { status: 502, detail: Some(detail) })
                if detail == "message"
        ));
        assert!(matches!(
            Cause::from(ClientError::Ureq(ureq::Error::ConnectionFailed)),
            Cause::ServerUnavailable(ServerError::Transport(_))
        ));
        assert!(matches!(
            Cause::from(status_error(StatusCode::FORBIDDEN)),
            Cause::ApiClient(_)
        ));
    }
}
