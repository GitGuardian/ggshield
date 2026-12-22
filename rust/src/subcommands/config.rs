//! `ggshield config`: the commands that manage the configuration.

pub mod get;
pub mod list;
pub mod set;
pub mod unset;

use clap::{ArgMatches, Args, ValueEnum};
use gg_credential_store::CredentialStore;
use gg_url::DashboardUrl;

use crate::config::{Setting, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::subcommands::build_config_and_services;
use crate::subcommands::config::get::GetArgs;
use crate::subcommands::config::list::ListArgs;
use crate::subcommands::config::set::SetArgs;
use crate::subcommands::config::unset::UnsetArgs;

/// Config file keys that the config commands ignore, so that they can print, replace and remove an invalid `instance`.
const IGNORED_KEYS: [&str; 1] = ["instance"];

/// The arguments of `ggshield config`. A subcommand is required: `ggshield config`
/// and the subcommands that only Python has fail the parse and go to Python, as does
/// `ggshield config --help`.
#[derive(Debug, Args)]
pub struct ConfigCommand {
    #[command(subcommand)]
    pub command: ConfigSubcommand,
}

/// The subcommands of `ggshield config` that run in Rust.
#[derive(Debug, clap::Subcommand)]
pub enum ConfigSubcommand {
    /// Print the value of the given configuration key.
    ///
    /// Supported keys:
    /// - `default_token_lifetime`
    /// - `instance`
    Get(GetArgs),
    /// Print the list of configuration keys and values.
    List(ListArgs),
    /// Update the value of the given configuration key.
    ///
    /// Supported keys:
    /// - `default_token_lifetime`
    /// - `instance`
    Set(SetArgs),
    /// Remove the value of the given configuration key.
    ///
    /// Supported keys:
    /// - `default_token_lifetime`
    /// - `instance`
    Unset(UnsetArgs),
}

/// A setting that the config commands read or change.
#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum ConfigKey {
    /// The lifetime in days of new tokens, in `auth_config.yaml`.
    DefaultTokenLifetime,
    /// The default instance, in the global config file.
    Instance,
}

/// Runs a `ggshield config` command and applies the default exit code policy.
pub fn run(command: ConfigCommand, matches: ArgMatches) -> Result<ExitCode, Failure> {
    let sources = match Sources::load(matches) {
        Ok(sources) => sources,
        Err(error) => return ExitCodePolicy::default().apply(Err(error)),
    };
    ExitCodePolicy::default().apply(run_command(command, sources))
}

/// Runs a config command without the `instance` of the config files, which it passes to `config get` and `config list`.
fn run_command(command: ConfigCommand, sources: Sources) -> Result<ExitCode, Error> {
    let user_instance = sources.setting::<String, _>(Setting::new().key("instance"))?;
    let sources = sources
        .without_local_keys(&IGNORED_KEYS)
        .without_global_keys(&IGNORED_KEYS);
    let (config, services) = build_config_and_services(&sources)?;
    match command.command {
        ConfigSubcommand::Get(args) => get::run(
            &args,
            user_instance.value().map(String::as_str),
            &config,
            &services,
        ),
        ConfigSubcommand::List(args) => {
            list::run(&args, user_instance.value().map(String::as_str), &services)
        }
        ConfigSubcommand::Set(args) => set::run(&args, &sources, &services),
        ConfigSubcommand::Unset(args) => unset::run(&args, &sources, &services),
    }
}

/// Returns the URL of the stored instance whose name or URL is `name_or_url`, or
/// `Cause::UnknownInstance`.
pub fn find_instance(store: &CredentialStore, name_or_url: &str) -> Result<DashboardUrl, Error> {
    store
        .find_instance(name_or_url)?
        .ok_or_else(|| Cause::UnknownInstance(name_or_url.to_owned()).into())
}

/// Writes the lifetime `days` to `auth_config.yaml`, for the instance whose name or URL
/// is `instance`, or else as the global lifetime. Without `days`, the lifetime is
/// removed. An instance that is not stored is `Cause::UnknownInstance`.
pub fn write_default_token_lifetime(
    store: &CredentialStore,
    instance: Option<&str>,
    days: Option<u32>,
) -> Result<(), Error> {
    let instance = instance
        .map(|name_or_url| find_instance(store, name_or_url))
        .transpose()?;
    store.set_setting(gg_credential_store::Setting::DefaultTokenLifetime { instance, days })?;
    Ok(())
}
