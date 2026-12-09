pub mod enroll;

use clap::{ArgMatches, Args, Subcommand};
use gg_credential_store::OsStoreErrorReason;

use crate::cli::CommandInfo;
use crate::config::Sources;
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::subcommands::build_config_and_services;
use crate::subcommands::machine::enroll::EnrollArgs;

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
