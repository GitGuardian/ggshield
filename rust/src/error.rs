//! This module declares the top-level ggshield error.
//!
//! This error is the only error that should be stringified/returned by the CLI.
//! An error cause should not refer to a specific command. Callers should instead
//! use the `context` vector to add context-specific information to an error.
use std::error::Error as StdError;
use std::io;
use std::path::PathBuf;

use gg_url::DashboardUrl;
use gitguardian_api::models::api_token::scope::ApiTokenScope;

use crate::ai_agent::SettingsError;
use crate::config::ConfigError;
use crate::git::GitError;
use crate::git_hooks::GitHookError;
use crate::subcommands::auth::login::LoginError;
use crate::subcommands::secret::scan::ai_hook::config::CredentialStoreError;
use crate::subcommands::secret::scan::ai_hook::{ApiError, HookInputError};
use crate::tls::TlsError;

/// The next step for a machine whose machine access token GitGuardian no longer
/// accepts.
pub const ENROLL_AGAIN: &str = "Run `ggshield machine enroll` to enroll this machine again.";

#[derive(Debug, thiserror::Error)]
pub struct Error {
    cause: Cause,
    context: Vec<String>,
}

/// The cause of an error.
/// This is the high-level reason for a failed operation.
/// Context-specific information should be added to [Error]'s context vector.
#[derive(Debug, thiserror::Error)]
pub enum Cause {
    #[error(transparent)]
    HookInput(#[from] HookInputError),
    #[error("ggshield does not recognize the AI agent that called it")]
    UnrecognizedAgent,
    #[error("ggshield could not authenticate to GitGuardian")]
    Unauthorized,
    #[error("a GitGuardian API key is needed to use ggshield")]
    MissingApiKey,
    #[error("instance '{0}' authentication expired, please authenticate again")]
    AuthenticationExpired(DashboardUrl),
    #[error(transparent)]
    CredentialStore(#[from] CredentialStoreError),
    #[error(transparent)]
    TokenStore(#[from] gg_credential_store::CredentialStoreError),
    #[error(
        "the GitGuardian token is missing the required scopes: {}",
        .0.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
    )]
    MissingScopes(Vec<ApiTokenScope>),
    #[error(
        "GitGuardian refused the machine access token: it is not bound to the machine ID recorded \
         with it"
    )]
    MachineMismatch,
    #[error(transparent)]
    ApiClient(gitguardian_client::Error),
    #[error("GitGuardian did not scan the content: {0}")]
    NotScanned(String),
    #[error("the custom source was not found in GitGuardian")]
    SourceNotFound,
    #[error("Could not read the scan result sent by GitGuardian")]
    UnreadableScanResult,
    #[error("the GitGuardian quota is used up: no more API calls available")]
    QuotaLimitReached,
    #[error("ggshield could not load its configuration")]
    Config(#[from] ConfigError),
    #[error("Invalid scheme for {kind} URL '{url}', expected HTTPS")]
    InvalidUrlScheme { kind: &'static str, url: String },
    #[error(transparent)]
    FileSystem(#[from] gg_fs::Error),
    #[error("ggshield could not read the input")]
    Input(#[source] io::Error),
    #[error("ggshield could not write the result")]
    Output(#[source] io::Error),
    #[error(
        "some content could not be scanned:{}",
        .0.iter().map(|error| format!("\n  {error}")).collect::<String>()
    )]
    ScanFailures(Vec<Error>),
    #[error("cannot read the JSON in {}", .path.display())]
    InvalidJson {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error(transparent)]
    Usage(#[from] clap::Error),
    #[error("invalid setting")]
    InvalidSetting(#[source] Box<dyn StdError + Send + Sync>),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(transparent)]
    ServerUnavailable(#[from] ApiError),
    #[error("bad API response")]
    UnexpectedResponse(#[source] serde_json::Error),
    #[error(transparent)]
    Git(#[from] GitError),
    #[error("internal error")]
    Internal,
    #[error("machine access tokens are not available on this workspace")]
    MachineTokensUnavailable,
    #[error("GitGuardian refused this machine: {0}")]
    MachineRefused(String),
    #[error("this machine has no usable machine access token")]
    NoUsableMachineToken,
    #[error("root or administrator rights are required")]
    PrivilegesRequired,
    #[error("no target users to plant honeytokens for")]
    NoTargetUsers,
    /// A failure that no other cause describes. Its source tells what failed.
    #[error("the operation failed")]
    Failed(#[source] Box<dyn StdError + Send + Sync>),
    #[error("the honeytokens could not all be synchronized")]
    DeploymentFailures(Vec<Error>),
    #[error("the native hook does not support {0}")]
    #[cfg_attr(
        any(target_os = "macos", target_os = "linux", windows),
        allow(dead_code)
    )]
    Unsupported(String),
    /// The person ended the input that a prompt waited for.
    #[error("Aborted!")]
    Aborted,
    #[error(transparent)]
    Login(#[from] LoginError),
    /// A git hook could not be installed.
    #[error(transparent)]
    GitHook(#[from] GitHookError),
    /// The hook settings file of an AI agent cannot be parsed or updated.
    #[error(
        "Failed to {} {}: {error}. Please fix or remove the file before installing hooks.",
        error.verb(),
        path.display()
    )]
    AgentSettings { path: PathBuf, error: SettingsError },
    /// The hook settings file of an AI agent cannot be read or written.
    #[error("cannot use the AI hook settings")]
    AgentSettingsFile(#[source] gg_fs::Error),
    /// Steps of `machine setup` failed. Each step reported its failure.
    #[error("the setup failed for: {}", .0.join(", "))]
    SetupStepFailures(Vec<&'static str>),
}

impl Error {
    pub fn cause(&self) -> &Cause {
        &self.cause
    }

    /// Whether the API rejected the token, for the command or for a part of a scan.
    pub fn is_unauthorized(&self) -> bool {
        match &self.cause {
            Cause::Unauthorized => true,
            Cause::ScanFailures(errors) => errors.iter().any(Error::is_unauthorized),
            _ => false,
        }
    }

    pub fn context(mut self, context: impl Into<String>) -> Self {
        self.context.push(context.into());
        self
    }

    pub fn context_lines(&self) -> &[String] {
        &self.context
    }

    pub fn summary(&self) -> String {
        let mut summary = self.cause.to_string();
        let mut source = std::error::Error::source(&self.cause);
        while let Some(error) = source {
            let detail = error.to_string();
            if !summary.ends_with(&detail) {
                summary.push_str(&format!(": {detail}"));
            }
            source = error.source();
        }
        summary
    }
}

impl<T: Into<Cause>> From<T> for Error {
    /// Returns the error for `cause`. A machine mismatch comes with its next step,
    /// so that every command shows it.
    fn from(cause: T) -> Self {
        let cause = cause.into();
        let context = match cause {
            Cause::MachineMismatch => vec![ENROLL_AGAIN.to_owned()],
            _ => Vec::new(),
        };
        Error { cause, context }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.summary())?;
        for context in &self.context {
            write!(f, "\n  {context}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GIVEN an error with a source and two contexts
    /// WHEN it is displayed
    /// THEN the source follows the cause and each context is on its own line.
    #[test]
    fn display_shows_the_source_chain_then_the_context() {
        let source = serde_json::from_str::<serde_json::Value>("{").expect_err("invalid JSON");
        let expected =
            format!("Failed to parse JSON from stdin: {source}\n  first context\n  second context");

        let error = Error::from(HookInputError::Json(source))
            .context("first context")
            .context("second context");

        assert_eq!(error.to_string(), expected);
    }
}
