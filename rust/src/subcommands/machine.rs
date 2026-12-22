#[cfg(feature = "machine-doctor")]
pub mod doctor;
pub mod enroll;
pub mod renew;
pub mod setup;

use clap::{ArgMatches, Args, Subcommand};
use gg_credential_store::OsStoreErrorReason;

use crate::cli::CommandInfo;
use crate::config::Sources;
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::subcommands::build_config_and_services;
#[cfg(feature = "machine-doctor")]
use crate::subcommands::machine::doctor::DoctorArgs;
use crate::subcommands::machine::enroll::EnrollArgs;
use crate::subcommands::machine::renew::RenewArgs;
use crate::subcommands::machine::setup::SetupArgs;

/// The keys of the local config file that the machine commands ignore. The
/// directory a machine command runs in must not choose the server or the TLS check.
const IGNORED_LOCAL_KEYS: [&str; 2] = ["instance", "insecure"];

/// The arguments of `ggshield machine`.
#[derive(Debug, Args)]
pub struct MachineCommand {
    #[command(subcommand)]
    pub command: MachineSubcommand,
}

/// The subcommands of `ggshield machine`.
#[derive(Debug, Subcommand)]
pub enum MachineSubcommand {
    /// Enroll this machine and store its machine access token.
    ///
    /// Run this command as root or as an administrator, for example from a device
    /// management tool. It reads the enrollment token, a service account token with
    /// the `endpoints:enroll` scope, from the `GITGUARDIAN_ENROLLMENT_TOKEN`
    /// environment variable. The machine access token is then used by every user
    /// of the machine.
    ///
    /// The command does nothing when the machine is already enrolled. It exits with
    /// 5 when machine access tokens are not available on the workspace, and with 6
    /// when GitGuardian refuses to enroll the machine.
    Enroll(EnrollArgs),
    /// Renew the machine access token of this machine.
    ///
    /// Run this command as root or as an administrator, for example each day from a
    /// device management tool. It replaces the machine access token with a new one
    /// that has the same scopes and the longest lifetime that the workspace allows.
    /// The previous token stops working five minutes after the renewal.
    ///
    /// The command exits with 7 when the machine holds no usable machine access
    /// token: run `ggshield machine enroll` then. It exits with 5 when machine access
    /// tokens are not available on the workspace, and with 6 when GitGuardian
    /// refuses to renew the token, for example because the machine is blocked.
    Renew(RenewArgs),
    /// Set up ggshield protection on this machine.
    ///
    /// Configures every protection in one idempotent run: the ggshield AI hook for
    /// each detected AI coding assistant, the global git pre-commit and pre-push
    /// hooks, and a honeytoken of each type the workspace offers. Then registers
    /// the machine and its users on the Endpoints page. The command exits with 1
    /// when a step failed.
    Setup(SetupArgs),
    /// Check that this machine's ggshield protections are correctly set up.
    ///
    /// Verifies the AI hooks are configured for every expected event of each
    /// detected assistant (in the user's settings and the current project; as
    /// root, in each user's home), that the git hooks are installed, that no
    /// higher-precedence `core.hooksPath` override (e.g. Husky or lefthook)
    /// shadows ggshield's git hook in the current context, and that the
    /// GitGuardian token is reachable and carries the scopes the configured
    /// protections need (including `honeytokens:write`, which needs the
    /// honeytoken product and, on a personal access token, the Manager role, and
    /// `ai-discover:send`, available on every plan).
    ///
    /// The checks are read-only: they never install, scan, or change anything
    /// (`--probe` sends one test scan). Each failed check prints how to fix it
    /// (hooks via `ggshield machine setup` — except a shadowing `core.hooksPath`,
    /// which git precedence means must be integrated into that hook manager or
    /// unset; scopes via a token that carries them). Exits non-zero if any check
    /// fails, so it can gate an MDM rollout.
    #[cfg(feature = "machine-doctor")]
    Doctor(DoctorArgs),
}

/// Runs a machine command and applies the default exit code policy to its result.
pub fn run(
    command: MachineCommand,
    matches: ArgMatches,
    command_info: CommandInfo,
) -> Result<ExitCode, Failure> {
    let result = run_command(command, matches, &command_info);
    ExitCodePolicy::default().apply(result)
}

/// Runs a machine command without `.env`, and without the instance and the
/// `insecure` setting of the local config file.
fn run_command(
    command: MachineCommand,
    matches: ArgMatches,
    command_info: &CommandInfo,
) -> Result<ExitCode, Error> {
    let sources = Sources::load(matches)?
        .without_dot_env()
        .without_local_keys(&IGNORED_LOCAL_KEYS);
    let (config, services) = build_config_and_services(&sources)?;
    match command.command {
        MachineSubcommand::Enroll(_) => enroll::run(&services, &sources, &config, command_info),
        MachineSubcommand::Renew(_) => renew::run(&services, &config, command_info),
        MachineSubcommand::Setup(args) => {
            setup::run(&args, &services, &sources, &config, command_info)
        }
        #[cfg(feature = "machine-doctor")]
        MachineSubcommand::Doctor(args) => {
            doctor::run(&args, &services, &sources, &config, command_info)
        }
    }
}

/// Returns why the keychain did not take the machine access token.
fn keychain_failure(reason: &OsStoreErrorReason) -> String {
    match reason {
        OsStoreErrorReason::Disabled => "the keychain is disabled".to_owned(),
        OsStoreErrorReason::UnsupportedCaller => {
            "this ggshield is not signed by GitGuardian".to_owned()
        }
        OsStoreErrorReason::Locked => "the System keychain is locked".to_owned(),
        OsStoreErrorReason::Unavailable(detail) | OsStoreErrorReason::Refused(detail) => {
            detail.clone()
        }
    }
}
