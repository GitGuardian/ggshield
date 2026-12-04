use std::borrow::Cow;
use std::path::PathBuf;
use std::time::Duration;

use gg_credential_store::{Cause as StoreCause, Credential, CredentialStore, ReadRequest};
use gg_fs::locations::{Dir, Locations};
use gg_url::{ApiUrl, DashboardUrl};
use gitguardian_api::ApiConfig;
use gitguardian_api::api::v1::api_token::RetrieveCurrentApiToken;
use gitguardian_api::error::ApiError;
use gitguardian_api::http::header::USER_AGENT;
use gitguardian_api::http::{HeaderValue, StatusCode};
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use gitguardian_api::versions::WithVersions;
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
    /// Returns the services for `config`, with `ui` for the messages and the progress.
    pub fn new(config: &Config, ui: Ui) -> Result<Self, Error> {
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
            ui,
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
        let credential = self.read_token(config, &read_request)?;
        let api_url = ApiUrl::from(instance.clone());
        let client = self.client(config, &credential.token)?;

        let (current_token, versions) = client.send(&WithVersions(RetrieveCurrentApiToken))?;
        let current_token = current_token.map_err(ClientError::Api)?;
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
            secrets_engine_version: versions.secrets_engine_version,
        })
    }

    /// Returns the token that `request` asks for, for the instance of `config`.
    /// Without a token, the error tells how to get one.
    fn read_token(&self, config: &Config, request: &ReadRequest) -> Result<Credential, Error> {
        let instance = config.instance.value();
        self.credential_store
            .read(instance, request)
            .map_err(|error| match error.cause() {
                StoreCause::NoToken => missing_api_key(instance),
                _ => Error::from(error),
            })
    }

    /// Returns a client for the instance of `config` that sends `token`, without
    /// checking the token. The client retries a failed request up to five times.
    /// Warns, through the `Ui`, when certificates are not verified.
    fn client(&self, config: &Config, token: &str) -> Result<Client, Error> {
        let api_url = ApiUrl::from(config.instance.value().clone());
        let mut api_config = ApiConfig::with_api_url(token, &api_url)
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
        if *config.insecure.value() {
            self.ui.warning(
                "SSL verification is disabled. Your connection to the GitGuardian \
                 API is NOT encrypted and is vulnerable to man-in-the-middle attacks. \
                 Traffic, including API keys and scan results, can be intercepted and \
                 modified.",
            );
            self.ui.warning(
                "To securely use self-signed certificates, disable this option and \
                 install your certificate in your system's trust store. See: \
                 https://docs.gitguardian.com/ggshield-docs/configuration#support-for-self-signed-certificates"
            );
        }
        Ok(Client::with_agent(api_config, self.agent.clone()).with_retry_policy(retry_policy))
    }
}

/// The error for an instance without a token, with how to get one.
fn missing_api_key(instance: &DashboardUrl) -> Error {
    let login = if *instance == DashboardUrl::default() {
        "ggshield auth login".to_owned()
    } else {
        format!("ggshield auth login --instance {instance}")
    };
    Error::from(Cause::MissingApiKey)
        .context(format!(
            "To get one, authenticate to your dashboard by running: {login}"
        ))
        .context("Alternatively, set the GITGUARDIAN_API_KEY environment variable.")
        .context(
            "Read the following documentation for more information: \
             https://docs.gitguardian.com/ggshield-docs/reference/auth/login",
        )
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
