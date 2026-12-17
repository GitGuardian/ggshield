//! `ggshield config get`: prints a setting of the user.

use clap::{ArgAction, Args, ValueEnum};
use gg_credential_store::CredentialStore;

use crate::config::{Config, ConfigParameterValue};
use crate::error::Error;
use crate::exit_code::ExitCode;
use crate::output::Output;
use crate::services::Services;
use crate::subcommands::config::{ConfigKey, find_instance};

/// The arguments of `ggshield config get`.
#[derive(Debug, Args)]
pub struct GetArgs {
    /// The key to print.
    #[arg(value_enum, value_name = "KEY")]
    key: ConfigKey,
    /// The instance, by URL or by name, whose own value to print.
    // Not `instance`, so that `Config` does not read it as the selected instance.
    #[arg(long = "instance", id = "instance_url", value_name = "URL")]
    instance_url: Option<String>,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Runs `ggshield config get`. `user_instance` is the `instance` of the config
/// files. The command prints `<key>: <value>`, with `not set` for a missing value.
/// Panics if clap skips a variant of `ConfigKey`.
pub fn run(
    args: &GetArgs,
    user_instance: Option<&str>,
    config: &Config,
    services: &Services,
) -> Result<ExitCode, Error> {
    let value = match args.key {
        ConfigKey::Instance => user_instance.map(str::to_owned),
        ConfigKey::DefaultTokenLifetime => {
            // An empty `--instance` counts as not given, as in Python.
            let instance_url = args.instance_url.as_deref().filter(|url| !url.is_empty());
            let store = &services.credential_store;
            default_token_lifetime(instance_url, user_instance, config, store)?
                .map(|days| days.to_string())
        }
    };
    let key = args.key.to_possible_value().expect("no key is skipped");
    let value = value.as_deref().unwrap_or("not set");
    Output::new(None).text(&format!("{}: {value}", key.get_name()))?;
    Ok(ExitCode::Success)
}

/// Returns the lifetime in days of `instance_url`, or without it the global lifetime, else that of the selected instance.
// A nested type: a failed read of `auth_config.yaml` is an error, an unset lifetime is `None`.
fn default_token_lifetime(
    instance_url: Option<&str>,
    user_instance: Option<&str>,
    config: &Config,
    store: &CredentialStore,
) -> Result<Option<u32>, Error> {
    if let Some(name_or_url) = instance_url {
        let instance = find_instance(store, name_or_url)?;
        return Ok(store.instance_default_token_lifetime(&instance)?);
    }
    if let Some(days) = store.default_token_lifetime(None)? {
        return Ok(Some(days));
    }
    // The selected instance: the one of the command line or the environment, else
    // the one of the config files, else the enrolled or the default instance.
    let chosen = config.instance.values().iter().find(|value| {
        matches!(
            value,
            ConfigParameterValue::CommandArg(_)
                | ConfigParameterValue::DotEnv(_)
                | ConfigParameterValue::ProcessEnv(_)
        )
    });
    if let Some(value) = chosen {
        return Ok(store.instance_default_token_lifetime(value.get())?);
    }
    let Some(name_or_url) = user_instance.filter(|instance| !instance.is_empty()) else {
        return Ok(store.instance_default_token_lifetime(config.instance.value())?);
    };
    match store.find_instance(name_or_url)? {
        Some(instance) => Ok(store.instance_default_token_lifetime(&instance)?),
        None => Ok(None),
    }
}
