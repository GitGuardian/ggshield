use std::fmt::Display;
use std::path::PathBuf;

use clap::error::ErrorKind;
use clap::{ArgAction, ArgMatches, Args, CommandFactory, Parser};
use gg_url::DashboardUrl;
use uuid::Uuid;

use crate::error::Error;
use crate::exit_code::{ExitCode, Failure};
use crate::subcommands::ai::{AiCommand, AiSubcommand, discover};
use crate::subcommands::api_status::{self, ApiStatusArgs};
use crate::subcommands::auth::{AuthCommand, AuthSubcommand};
use crate::subcommands::auth::{login, logout};
use crate::subcommands::config::{self, ConfigCommand};
use crate::subcommands::honeytoken::{
    HoneytokenCommand, HoneytokenSubcommand, create, create_with_context, plant,
};
use crate::subcommands::install::{self, InstallArgs};
use crate::subcommands::machine::{self, MachineCommand};
use crate::subcommands::quota::{self, QuotaArgs};
use crate::subcommands::secret::{SecretCommand, SecretSubcommand, ignore, scan};

/// ggshield's command-line interface.
#[derive(Debug, Parser)]
#[command(
    version = env!("GGSHIELD_VERSION"),
    args_override_self = true,
    disable_help_flag = true,
    disable_help_subcommand = true
)]
pub struct GGShield {
    #[command(flatten)]
    pub global_options: GlobalOptions,

    #[command(subcommand)]
    pub command: Subcommand,
}

/// A run of a command.
#[derive(Debug, Clone)]
pub struct CommandInfo {
    /// Identifies the run. The API requests and the JSON report of the command
    /// carry it.
    pub id: Uuid,
    /// The command without its options and arguments, for example
    /// `ggshield secret scan docset`.
    pub path: String,
}

impl CommandInfo {
    /// Returns a new run of the command that `matches` selects. The path holds the
    /// program and the subcommands, without options and arguments.
    pub fn new(matches: &ArgMatches) -> Self {
        let mut path = vec![env!("CARGO_PKG_NAME")];
        let mut level = matches;
        while let Some((name, subcommand)) = level.subcommand() {
            path.push(name);
            level = subcommand;
        }
        Self {
            id: Uuid::new_v4(),
            path: path.join(" "),
        }
    }
}

/// Subcommands of the ggshield CLI
///
/// Only a native command without subcommands has a help flag, which clap prints.
/// `ggshield` and the groups of commands have none: their help comes from Python,
/// which knows every command. A group whose subcommands are partly native, such as
/// `auth`, requires a subcommand, so that `ggshield auth` and its other subcommands
/// fail the parse and go to Python.
#[derive(Debug, clap::Subcommand)]
pub enum Subcommand {
    /// Commands to work with AI agents.
    Ai(AiCommand),
    /// Show API status and version, along with API key and instance sources.
    ApiStatus(ApiStatusArgs),
    Machine(MachineCommand),
    Secret(SecretCommand),
    /// Commands to manage authentication.
    Auth(AuthCommand),
    /// Commands to manage configuration.
    Config(ConfigCommand),
    /// Commands to work with honeytokens.
    Honeytoken(HoneytokenCommand),
    /// Show the remaining quota of API calls available for the entire workspace.
    Quota(QuotaArgs),
    /// Installs ggshield as a pre-commit or pre-push hook.
    Install(InstallArgs),
}

impl Subcommand {
    /// Runs the command of `matches`. The command loads its sources and applies its
    /// exit code policy.
    pub fn run(self, matches: ArgMatches) -> Result<ExitCode, Failure> {
        let command_info = CommandInfo::new(&matches);
        match self {
            Subcommand::Ai(AiCommand {
                command: AiSubcommand::Discover(args),
            }) => discover::run(args, matches, command_info),
            Self::ApiStatus(args) => api_status::run(args, matches, command_info),
            Subcommand::Machine(command) => machine::run(command, matches, command_info),
            Subcommand::Secret(SecretCommand {
                command: SecretSubcommand::Ignore(args),
            }) => ignore::run(args, matches),
            Subcommand::Secret(SecretCommand {
                command: SecretSubcommand::Scan(command),
            }) => scan::run(command, matches, command_info),
            Subcommand::Auth(AuthCommand {
                command: AuthSubcommand::Login(args),
            }) => login::run(args, matches, command_info),
            Subcommand::Auth(AuthCommand {
                command: AuthSubcommand::Logout(args),
            }) => logout::run(args, matches, command_info),
            Subcommand::Config(command) => config::run(command, matches),
            Subcommand::Honeytoken(HoneytokenCommand {
                command: HoneytokenSubcommand::Create(args),
            }) => create::run(args, matches, command_info),
            Subcommand::Honeytoken(HoneytokenCommand {
                command: HoneytokenSubcommand::CreateWithContext(args),
            }) => create_with_context::run(args, matches, command_info),
            Subcommand::Honeytoken(HoneytokenCommand {
                command: HoneytokenSubcommand::Plant(args),
            }) => plant::run(args, matches, command_info),
            Subcommand::Quota(args) => quota::run(args, matches, command_info),
            Subcommand::Install(args) => install::run(args, matches),
        }
    }
}

#[derive(Debug, Args)]
pub struct GlobalOptions {
    /// Set a custom config file. Ignores local and global config files.
    #[arg(long, short, value_name = "FILE")]
    pub config_path: Option<PathBuf>,
    /// URL of the instance to use.
    #[arg(long, value_name = "URL")]
    pub instance: Option<DashboardUrl>,
    /// Verbose display mode.
    #[arg(long, short, global = true, action = ArgAction::Count)]
    pub verbose: u8,
    /// Send log output to stderr. Equivalent to `--log-file -`.
    #[arg(long, global = true)]
    pub debug: bool,
    /// Send log output to FILE. Use '-' to redirect to stderr.
    #[arg(long, global = true, value_name = "FILE")]
    pub log_file: Option<PathBuf>,
    /// Skip all certificate verification checks. WARNING: this option makes the transfer insecure.
    #[arg(long, global = true)]
    pub insecure: bool,
    /// Deprecated: use --insecure.
    #[arg(long, global = true)]
    pub allow_self_signed: bool,
    /// After executing commands, check if a new version of ggshield is available.
    #[arg(long, global = true, conflicts_with = "no_check_for_updates")]
    pub check_for_updates: bool,
    /// After executing commands, do not check if a new version of ggshield is available.
    #[arg(long, global = true, conflicts_with = "check_for_updates")]
    pub no_check_for_updates: bool,
}

/// The `--instance` option after the name of a command. As in Python, only the
/// commands that declare it take it there: elsewhere, it goes before the command.
#[derive(Debug, Default, Args)]
pub struct InstanceArgs {
    /// URL of the instance to use.
    #[arg(long, value_name = "URL")]
    pub instance: Option<DashboardUrl>,
}

/// Returns a usage error of the subcommand at `path`, such as `["auth", "login"]`.
/// clap prints it with the usage of that subcommand.
pub fn usage_error(path: &[&str], message: impl Display) -> Error {
    let mut command = GGShield::command();
    command.build();
    let subcommand = path
        .iter()
        .try_fold(&mut command, |level, name| level.find_subcommand_mut(name));
    match subcommand {
        Some(subcommand) => subcommand.error(ErrorKind::ValueValidation, message),
        None => GGShield::command().error(ErrorKind::ValueValidation, message),
    }
    .into()
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use clap::error::ErrorKind;
    use yare::parameterized;

    use super::*;

    /// GIVEN a help request after a native command
    /// WHEN the command line is parsed
    /// THEN clap shows the help of the command.
    #[parameterized(
        long = { &["ggshield", "api-status", "--help"] },
        short = { &["ggshield", "api-status", "-h"] },
        with_options = { &["ggshield", "api-status", "--json", "--help"] },
        after_a_global_option = { &["ggshield", "--config-path", "x", "api-status", "-h"] },
        nested = { &["ggshield", "secret", "scan", "docset", "--help"] },
        nested_with_group_options = { &["ggshield", "secret", "scan", "--json", "docset", "-h"] },
        login_long = { &["ggshield", "auth", "login", "--help"] },
        login_short = { &["ggshield", "auth", "login", "-h"] },
        login_with_options = { &["ggshield", "auth", "login", "--method", "token", "--help"] },
        logout = { &["ggshield", "auth", "logout", "--help"] },
        machine_enroll = { &["ggshield", "machine", "enroll", "--help"] },
        machine_renew = { &["ggshield", "machine", "renew", "--help"] },
        quota = { &["ggshield", "quota", "--help"] },
    )]
    fn the_help_of_a_native_command_is_shown(arguments: &[&str]) {
        let error = GGShield::try_parse_from(arguments).expect_err("help");

        assert_eq!(error.kind(), ErrorKind::DisplayHelp);
    }

    /// GIVEN a help request for ggshield itself or for a group of commands
    /// WHEN the command line is parsed
    /// THEN it fails without showing help, so it goes to Python: only Python
    /// knows every command.
    #[parameterized(
        long = { &["ggshield", "--help"] },
        short = { &["ggshield", "-h"] },
        before_a_native_command = { &["ggshield", "--help", "api-status"] },
        group = { &["ggshield", "secret", "--help"] },
        nested_group = { &["ggshield", "secret", "scan", "-h"] },
        nested_group_before_a_native_command = { &["ggshield", "secret", "scan", "--help", "docset"] },
        auth_group = { &["ggshield", "auth", "--help"] },
        honeytoken_group = { &["ggshield", "honeytoken", "--help"] },
        machine_group = { &["ggshield", "machine", "--help"] },
    )]
    fn the_help_of_ggshield_and_of_groups_is_not_native(arguments: &[&str]) {
        let error = GGShield::try_parse_from(arguments).expect_err("unknown argument");

        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }

    /// GIVEN the help subcommand
    /// WHEN the command line is parsed
    /// THEN it fails, so it goes to Python.
    #[parameterized(
        alone = { &["ggshield", "help"] },
        for_a_native_command = { &["ggshield", "help", "api-status"] },
    )]
    fn the_help_subcommand_does_not_parse(arguments: &[&str]) {
        let error = GGShield::try_parse_from(arguments).expect_err("help");

        assert_ne!(error.kind(), ErrorKind::DisplayHelp);
    }

    /// GIVEN a command line with options before and between the subcommands
    /// WHEN the run of its command is created
    /// THEN the path is the program and the subcommands, without the options.
    #[test]
    fn the_command_path_lists_the_subcommands() {
        let matches = GGShield::command()
            .try_get_matches_from([
                "ggshield",
                "--verbose",
                "secret",
                "scan",
                "--exit-zero",
                "docset",
                "file.jsonl",
            ])
            .expect("arguments");

        assert_eq!(
            CommandInfo::new(&matches).path,
            "ggshield secret scan docset"
        );
    }

    /// GIVEN a command line of `ggshield auth` that the native commands do not
    /// handle
    /// WHEN the command line is parsed
    /// THEN it fails, which hands it to Python.
    #[parameterized(
        group_alone = { &["ggshield", "auth"] },
        unknown_method = { &["ggshield", "auth", "login", "--method", "password"] },
        negative_lifetime = { &["ggshield", "auth", "login", "--lifetime", "-1"] },
    )]
    fn auth_command_lines_for_python_do_not_parse(arguments: &[&str]) {
        assert!(GGShield::try_parse_from(arguments).is_err());
    }

    /// GIVEN `--instance` before a command, or after a command that declares it in
    /// Python
    /// WHEN the command line is parsed
    /// THEN it parses.
    #[parameterized(
        before_machine_setup = { &["ggshield", "--instance", "https://gg.test", "machine", "setup"] },
        before_honeytoken_plant = { &["ggshield", "--instance", "https://gg.test", "honeytoken", "plant"] },
        before_install = { &["ggshield", "--instance", "https://gg.test", "install", "-m", "local"] },
        after_api_status = { &["ggshield", "api-status", "--instance", "https://gg.test"] },
        after_quota = { &["ggshield", "quota", "--instance", "https://gg.test"] },
        after_auth_login = { &["ggshield", "auth", "login", "--instance", "https://gg.test"] },
        after_auth_logout = { &["ggshield", "auth", "logout", "--instance", "https://gg.test"] },
        after_config_set = { &["ggshield", "config", "set", "default_token_lifetime", "30", "--instance", "https://gg.test"] },
        after_config_unset = { &["ggshield", "config", "unset", "default_token_lifetime", "--instance", "https://gg.test"] },
        after_machine_enroll = { &["ggshield", "machine", "enroll", "--instance", "https://gg.test"] },
        after_machine_renew = { &["ggshield", "machine", "renew", "--instance", "https://gg.test"] },
        after_secret_scan = { &["ggshield", "secret", "scan", "--instance", "https://gg.test", "docset", "f.jsonl"] },
        after_secret_scan_docset = { &["ggshield", "secret", "scan", "docset", "--instance", "https://gg.test", "f.jsonl"] },
    )]
    fn the_instance_option_is_accepted(arguments: &[&str]) {
        GGShield::try_parse_from(arguments).expect("arguments");
    }

    /// GIVEN `--instance` after a command that does not declare it in Python
    /// WHEN the command line is parsed
    /// THEN it fails with an unknown argument, as in Python.
    #[parameterized(
        after_machine_setup = { &["ggshield", "machine", "setup", "--instance", "https://gg.test"] },
        after_machine = { &["ggshield", "machine", "--instance", "https://gg.test", "setup"] },
        after_honeytoken_plant = { &["ggshield", "honeytoken", "plant", "--instance", "https://gg.test"] },
        after_install = { &["ggshield", "install", "-m", "local", "--instance", "https://gg.test"] },
        after_config = { &["ggshield", "config", "--instance", "https://gg.test", "set", "default_token_lifetime", "30"] },
        after_secret = { &["ggshield", "secret", "--instance", "https://gg.test", "scan", "docset", "f.jsonl"] },
    )]
    fn the_instance_option_is_rejected(arguments: &[&str]) {
        let error = GGShield::try_parse_from(arguments).expect_err("unknown argument");

        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
}
