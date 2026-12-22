//! `ggshield config unset`: removes a setting of the user.

use clap::{ArgAction, Args};

use crate::cli::InstanceArgs;
use crate::config::{ConfigFile, Setting, Sources};
use crate::error::Error;
use crate::exit_code::ExitCode;
use crate::services::Services;
use crate::subcommands::config::{ConfigKey, write_default_token_lifetime};

/// The arguments of `ggshield config unset`.
#[derive(Debug, Args)]
pub struct UnsetArgs {
    /// The key to remove.
    #[arg(value_enum, value_name = "KEY")]
    key: ConfigKey,
    #[command(flatten)]
    instance: InstanceArgs,
    /// Remove the global value and the value of every instance.
    #[arg(long)]
    all: bool,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Runs `ggshield config unset`. The key `default_token_lifetime` is removed from
/// `auth_config.yaml`. `--all` removes the global lifetime and that of every instance.
/// Without it, `--instance` removes the lifetime of the instance with that URL or name.
/// Without both options, the global lifetime is removed. The key `instance` is removed
/// from the global config file, and both options are ignored for it.
pub fn run(args: &UnsetArgs, sources: &Sources, services: &Services) -> Result<ExitCode, Error> {
    match args.key {
        ConfigKey::DefaultTokenLifetime if args.all => {
            services.credential_store.clear_default_token_lifetimes()?;
        }
        ConfigKey::DefaultTokenLifetime => {
            let instance = sources.setting::<String, _>(Setting::new().option("instance"))?;
            let instance = instance.value().map(String::as_str);
            write_default_token_lifetime(&services.credential_store, instance, None)?;
        }
        ConfigKey::Instance => ConfigFile::global_to_write()?
            .without_keys(&["instance"])
            .save()?,
    }
    Ok(ExitCode::Success)
}
