//! The errors that only `ggshield auth login` has, with the messages of Python.
//! Its other errors are the generic causes of `crate::error`.

/// Why a login failed.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("instance and SSO URL params do not match")]
    SsoUrlMismatch,
    #[error("No authorization code was provided.")]
    NoAuthorizationCode,
    #[error("Cannot create a token: {detail}.")]
    TokenNotCreated { detail: String },
    #[error("The created token is invalid.")]
    CreatedTokenInvalid,
    #[error("This is a machine token: only personal access tokens can be saved.")]
    MachineToken,
    #[error("Could not find unoccupied port.")]
    NoFreePort,
    #[error(
        "No answer from the browser after 10 minutes. If you reached the maximum number \
         of personal access tokens, revoke one at {dashboard}/api/personal-access-tokens, \
         then run 'ggshield auth login' again."
    )]
    BrowserTimeout { dashboard: String },
    /// The browser came back with an error, or with a code that was refused.
    #[error("{message}")]
    Callback { message: String },
}
