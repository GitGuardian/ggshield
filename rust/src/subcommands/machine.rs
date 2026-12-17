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
