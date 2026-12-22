//! The exit codes of ggshield, and how the configuration of a command changes them.
use crate::ai_agent::AgentSettingsError;
use crate::config::{Boolish, Setting, Sources};
use crate::error::{Cause, Error};
use crate::git::GitError;
use crate::git_hooks::GitHookError;

/// The exit codes of the ggshield command
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    Success,
    ScanFoundProblems,
    HookInputFailure,
    UsageFailure,
    HookBlock,
    AuthenticationFailure,
    ServerUnavailable,
    MachineTokensUnavailable,
    MachineRefused,
    NoUsableMachineToken,
    GenericFailure,
    Aborted,
    /// A git hook could not be installed because its directory or its script
    /// could not be read or written, or git failed.
    GitHookFailure,
    /// A step of `machine setup` failed, or a file it changes cannot be read.
    SetupFailure,
    /// A check of `machine doctor` failed.
    #[cfg_attr(not(feature = "machine-doctor"), allow(dead_code))]
    CheckFailure,
}

impl From<ExitCode> for i32 {
    fn from(code: ExitCode) -> Self {
        match code {
            ExitCode::Success => 0,
            ExitCode::ScanFoundProblems
            | ExitCode::HookInputFailure
            | ExitCode::Aborted
            | ExitCode::GitHookFailure
            | ExitCode::SetupFailure
            | ExitCode::CheckFailure => 1,
            ExitCode::UsageFailure | ExitCode::HookBlock => 2,
            ExitCode::AuthenticationFailure => 3,
            ExitCode::ServerUnavailable => 4,
            ExitCode::MachineTokensUnavailable => 5,
            ExitCode::MachineRefused => 6,
            ExitCode::NoUsableMachineToken => 7,
            ExitCode::GenericFailure => 128,
        }
    }
}

/// How the configuration of a command changes its exit code.
#[derive(Debug, Clone, Copy)]
pub struct ExitCodePolicy {
    /// Whether a scan that found secrets exits with success.
    pub exit_zero: bool,
    /// Whether an unavailable server fails the command.
    pub fail_on_server_error: bool,
}

impl Default for ExitCodePolicy {
    fn default() -> Self {
        Self {
            exit_zero: false,
            fail_on_server_error: true,
        }
    }
}

/// The error of a failed command and the exit code that its policy gives it.
#[derive(Debug)]
pub struct Failure {
    pub error: Error,
    pub code: ExitCode,
}

impl ExitCodePolicy {
    /// Returns the policy of a scan command, with `exit_zero` from `sources`.
    ///
    /// Fails if `GITGUARDIAN_EXIT_ZERO` is not a `Boolish`. An empty variable counts
    /// as unset.
    pub fn new(sources: &Sources) -> Result<Self, Error> {
        let exit_zero = sources
            .setting(
                Setting::new()
                    .option("exit_zero")
                    .variable("GITGUARDIAN_EXIT_ZERO")
                    .ignore_empty_variable()
                    .key("exit_zero")
                    .default_value(Boolish(false)),
            )
            .map_err(|error| error.context("option --exit-zero"))?;
        Ok(Self {
            exit_zero: exit_zero.value().0,
            ..Self::default()
        })
    }

    /// Returns the exit code of a command that finished with `result`. A failure
    /// keeps its error, which `main` prints. If the server is unavailable and the
    /// policy does not fail on it, the code is `Success` and the error says that
    /// the checks are skipped.
    pub fn apply(&self, result: Result<ExitCode, Error>) -> Result<ExitCode, Failure> {
        match result {
            Ok(ExitCode::ScanFoundProblems) if self.exit_zero => Ok(ExitCode::Success),
            Ok(code) => Ok(code),
            Err(error) => match Self::exit_code_of(&error) {
                ExitCode::ServerUnavailable if !self.fail_on_server_error => Err(Failure {
                    error: error.context("Skipping ggshield checks."),
                    code: ExitCode::Success,
                }),
                code => Err(Failure { error, code }),
            },
        }
    }

    /// Whether `error` leads to the exit code of an unavailable server.
    pub fn is_server_unavailable(error: &Error) -> bool {
        Self::exit_code_of(error) == ExitCode::ServerUnavailable
    }

    /// Returns the exit code that the cause of `error` leads to.
    ///
    /// Several scan failures lead to the exit code of the first one that is not a server
    /// outage, so that `fail_on_server_error` cannot hide another failure. A token
    /// that a scan request rejected is a usage failure, as in the Python ggshield.
    fn exit_code_of(error: &Error) -> ExitCode {
        match error.cause() {
            Cause::ScanFailures(failures) => failures
                .iter()
                .map(|failure| match failure.cause() {
                    Cause::Unauthorized => ExitCode::UsageFailure,
                    _ => Self::exit_code_of(failure),
                })
                .find(|code| *code != ExitCode::ServerUnavailable)
                .unwrap_or(ExitCode::ServerUnavailable),
            Cause::DeploymentFailures(failures) => {
                if failures
                    .iter()
                    .any(|failure| Self::exit_code_of(failure) == ExitCode::AuthenticationFailure)
                {
                    ExitCode::AuthenticationFailure
                } else {
                    ExitCode::GenericFailure
                }
            }
            Cause::HookInput(_) => ExitCode::HookInputFailure,
            Cause::SetupStepFailures(_)
            | Cause::AgentSettings(
                AgentSettingsError::File(_) | AgentSettingsError::Folder { .. },
            ) => ExitCode::SetupFailure,
            Cause::AgentSettings(
                AgentSettingsError::Parse { .. } | AgentSettingsError::Update { .. },
            ) => ExitCode::GenericFailure,
            Cause::GitHook(GitHookError::IsDirectory(_)) => ExitCode::UsageFailure,
            Cause::GitHook(
                GitHookError::AlreadyExists(_) | GitHookError::Git(GitError::NotFound(_)),
            ) => ExitCode::GenericFailure,
            Cause::GitHook(
                GitHookError::Git(_) | GitHookError::FileSystem(_) | GitHookError::Write { .. },
            ) => ExitCode::GitHookFailure,
            Cause::Unauthorized
            | Cause::MissingApiKey
            | Cause::AuthenticationExpired(_)
            | Cause::UnknownInstance(_)
            | Cause::CredentialStore(_)
            | Cause::TokenStore(_)
            | Cause::MachineMismatch => ExitCode::AuthenticationFailure,
            Cause::InvalidUrlScheme { .. }
            | Cause::Usage(_)
            | Cause::InvalidSetting(_)
            | Cause::NoTargetUsers => ExitCode::UsageFailure,
            Cause::ServerUnavailable(_) | Cause::NotScanned(_) => ExitCode::ServerUnavailable,
            Cause::Aborted => ExitCode::Aborted,
            Cause::MachineTokensUnavailable => ExitCode::MachineTokensUnavailable,
            Cause::MachineRefused(_) => ExitCode::MachineRefused,
            Cause::NoUsableMachineToken => ExitCode::NoUsableMachineToken,
            Cause::UnrecognizedAgent
            | Cause::Config(_)
            | Cause::FileSystem(_)
            | Cause::Input(_)
            | Cause::Output(_)
            | Cause::InvalidJson { .. }
            | Cause::Tls(_)
            | Cause::UnexpectedResponse(_)
            | Cause::Git(_)
            | Cause::Internal
            | Cause::Unsupported(_)
            | Cause::MissingScopes(_)
            | Cause::PrivilegesRequired
            | Cause::ApiClient(_)
            | Cause::SourceNotFound
            | Cause::QuotaLimitReached
            | Cause::UnreadableScanResult
            | Cause::Login(_)
            | Cause::Failed(_) => ExitCode::GenericFailure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subcommands::auth::login::LoginError;
    use crate::subcommands::secret::scan::ai_hook::ApiError;
    use crate::subcommands::secret::scan::ai_hook::config::CredentialStoreError;
    use crate::utils::test_utils::status_error;

    fn server_error() -> Cause {
        ApiError::Status {
            status: 503,
            detail: None,
        }
        .into()
    }

    /// GIVEN an error
    /// WHEN its exit code is resolved
    /// THEN it follows the cause.
    #[test]
    fn the_exit_code_follows_the_cause() {
        let invalid_url = Cause::InvalidUrlScheme {
            kind: "API",
            url: "http://example.com".into(),
        };
        for (cause, expected) in [
            (Cause::Unauthorized, ExitCode::AuthenticationFailure),
            (
                CredentialStoreError::Missing.into(),
                ExitCode::AuthenticationFailure,
            ),
            (invalid_url, ExitCode::UsageFailure),
            (server_error(), ExitCode::ServerUnavailable),
            (
                Cause::ApiClient(status_error(400, "")),
                ExitCode::GenericFailure,
            ),
            (Cause::Internal, ExitCode::GenericFailure),
            (Cause::Aborted, ExitCode::Aborted),
            (LoginError::MachineToken.into(), ExitCode::GenericFailure),
            (
                Cause::ScanFailures(vec![server_error().into(), Cause::Unauthorized.into()]),
                ExitCode::UsageFailure,
            ),
            (
                Cause::ScanFailures(vec![server_error().into(), server_error().into()]),
                ExitCode::ServerUnavailable,
            ),
        ] {
            let error = Error::from(cause);
            assert_eq!(ExitCodePolicy::exit_code_of(&error), expected, "{error}");
        }
    }

    /// GIVEN a policy with `exit_zero` and without `fail_on_server_error`
    /// WHEN results are resolved
    /// THEN secrets found and an unavailable server exit with success, and other
    /// errors keep their code.
    #[test]
    fn exit_zero_and_server_errors_follow_the_policy() {
        let policy = ExitCodePolicy {
            exit_zero: true,
            fail_on_server_error: false,
        };

        let failure_code = |cause: Cause| {
            policy
                .apply(Err(Error::from(cause)))
                .expect_err("failure")
                .code
        };

        assert!(matches!(
            policy.apply(Ok(ExitCode::ScanFoundProblems)),
            Ok(ExitCode::Success)
        ));
        assert_eq!(failure_code(server_error()), ExitCode::Success);
        assert_eq!(
            failure_code(Cause::Unauthorized),
            ExitCode::AuthenticationFailure
        );
    }
}
