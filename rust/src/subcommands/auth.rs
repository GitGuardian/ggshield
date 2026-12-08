//! `ggshield auth`: the commands that manage authentication.

mod api;
pub mod login;
pub mod logout;

use clap::Args;
use gg_credential_store::{Location, StoredToken};
use gg_url::DashboardUrl;
use gitguardian_client::Error as ClientError;

use crate::error::{Cause, Error};
use crate::services::Services;
use crate::subcommands::auth::login::LoginArgs;
use crate::subcommands::auth::logout::LogoutArgs;

/// The name of the credential store of the OS.
#[cfg(target_os = "macos")]
const OS_STORE: &str = "macOS Keychain";
#[cfg(windows)]
const OS_STORE: &str = "Windows Credential Manager";
#[cfg(target_os = "linux")]
const OS_STORE: &str = "Secret Service";
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
const OS_STORE: &str = "OS credential store";

/// The arguments of `ggshield auth`. A subcommand is required: `ggshield auth` and
/// the subcommands that only Python has fail the parse and go to Python, as does
/// `ggshield auth --help`.
#[derive(Debug, Args)]
pub struct AuthCommand {
    #[command(subcommand)]
    pub command: AuthSubcommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum AuthSubcommand {
    /// Authenticate with a GitGuardian instance.
    ///
    /// A successful authentication results in a personal access token. This token
    /// is stored in your configuration and used to authenticate your future
    /// requests.
    ///
    /// The default authentication method is `web`. ggshield launches a web browser
    /// to authenticate you to your GitGuardian instance, then automatically
    /// generates a token on your behalf.
    ///
    /// On a headless machine (SSH session, container, CI shell), use `--method oob`
    /// instead: ggshield prints the authorization URL, you open it on any device,
    /// sign in, and paste back the code shown by the dashboard.
    ///
    /// Alternatively, you can use `--method token` to authenticate using an already
    /// existing token. The minimum required scope for the token is `scan`.
    ///
    /// By default, the created token will have the `scan`, `honeytokens:check`,
    /// `endpoints:send`, and `ai-discover:send` scopes. Use the `--scopes` option to
    /// request extra scopes. You can find the list of available scopes in
    /// GitGuardian API documentation:
    /// https://docs.gitguardian.com/api-docs/authentication#scopes
    ///
    /// If a valid personal access token is already configured, this command simply
    /// displays a success message indicating that ggshield is already ready to use.
    Login(LoginArgs),
    /// Remove authentication for a GitGuardian instance.
    ///
    /// A successful logout results in the deletion of personal access token stored
    /// in the configuration. By default, the token will be revoked unless
    /// `--no-revoke` option is specified.
    ///
    /// If not specified, ggshield will logout from the default instance. The
    /// `--all` option can be used if you want to logout from all your GitGuardian
    /// instances.
    Logout(LogoutArgs),
}

/// The personal access tokens stored on the device, without their secrets. The
/// machine token is left out.
fn user_tokens(services: &Services) -> Result<Vec<StoredToken>, Error> {
    let mut tokens = services.credential_store.list()?.tokens;
    tokens.retain(|token| matches!(token.location, Location::UserOsStore | Location::UserFile));
    Ok(tokens)
}

/// The error of a request to `instance` that failed. A request that got no
/// answer is a connection failure. Another failure is an unexpected answer.
fn connection_error(error: ClientError, instance: &DashboardUrl) -> Error {
    match error {
        ClientError::Ureq(_) => Error::from(Cause::ApiClient(error))
            .context(format!("Failed to connect to {instance}.")),
        error => Error::from(Cause::from(error)).context(format!(
            "Unexpected answer from {instance}. Check your instance URL settings."
        )),
    }
}
