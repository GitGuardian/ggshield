//! `ggshield auth`: the commands that manage authentication.

pub mod login;

use clap::Args;

use crate::subcommands::auth::login::LoginArgs;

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
}
