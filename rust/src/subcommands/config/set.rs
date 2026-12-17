//! `ggshield config set`: changes a setting of the user.

use clap::{ArgAction, Args, ValueEnum};
use gg_credential_store::CredentialStore;
use gg_url::{DashboardUrl, HttpUrl};
use serde_yaml_ng::Value;

use crate::cli::{InstanceArgs, usage_error};
use crate::config::{ConfigFile, Setting, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::services::Services;

/// The subcommand path of `ggshield config set`, for its usage errors.
const SET_PATH: &[&str] = &["config", "set"];

/// The arguments of `ggshield config set`.
#[derive(Debug, Args)]
pub struct SetArgs {
    /// The key to change.
    #[arg(value_enum, value_name = "KEY")]
    key: ConfigKey,
    /// The new value.
    value: String,
    #[command(flatten)]
    instance: InstanceArgs,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// A setting that `ggshield config set` changes.
#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum ConfigKey {
    /// The lifetime in days of new tokens, in `auth_config.yaml`.
    DefaultTokenLifetime,
    /// The default instance, in the global config file.
    Instance,
}

/// Runs `ggshield config set`. `default_token_lifetime` goes to `auth_config.yaml`,
/// for the instance that `--instance` names by URL or by name if it is given, else
/// for every instance. `instance` goes to the global config file and cannot be set
/// per instance.
pub fn run(args: &SetArgs, sources: &Sources, services: &Services) -> Result<ExitCode, Error> {
    let instance = sources.setting::<String, _>(Setting::new().option("instance"))?;
    let instance = instance.value().map(String::as_str);
    match args.key {
        ConfigKey::DefaultTokenLifetime => {
            set_default_token_lifetime(&args.value, instance, &services.credential_store)?;
        }
        ConfigKey::Instance => set_instance(&args.value, instance)?,
    }
    Ok(ExitCode::Success)
}

/// Writes the lifetime `value` to `auth_config.yaml`, for the instance named by
/// `instance` or else for every instance.
fn set_default_token_lifetime(
    value: &str,
    instance: Option<&str>,
    store: &CredentialStore,
) -> Result<(), Error> {
    let Some(days) = parse_lifetime(value) else {
        return Err(usage_error(
            SET_PATH,
            format!(
                "default_token_lifetime must be an int from 0 to {}",
                u32::MAX
            ),
        ));
    };
    let instance = instance
        .map(|name_or_url| find_instance(store, name_or_url))
        .transpose()?;
    store.set_setting(gg_credential_store::Setting::DefaultTokenLifetime {
        instance,
        days: Some(days),
    })?;
    Ok(())
}

/// Writes the default instance `value`, as given, to the global config file. Fails if
/// `instance` is given or `value` is not a dashboard URL with a scheme.
fn set_instance(value: &str, instance: Option<&str>) -> Result<(), Error> {
    if instance.is_some() {
        return Err(usage_error(SET_PATH, "instance cannot be set per instance"));
    }
    if let Err(error) = value.parse::<DashboardUrl>() {
        return Err(usage_error(
            SET_PATH,
            format!("instance must be a dashboard URL: {error}"),
        ));
    }
    if value.parse::<HttpUrl>().is_err() {
        return Err(usage_error(
            SET_PATH,
            "instance must be a dashboard URL with a scheme, such as https://dashboard.gitguardian.com",
        ));
    }
    let mut file = ConfigFile::global_to_write()?;
    file.set("instance", Value::String(value.to_owned()));
    file.save()
}

/// Returns the URL of the stored instance whose name or URL is `name_or_url`, or `Cause::UnknownInstance`.
fn find_instance(store: &CredentialStore, name_or_url: &str) -> Result<DashboardUrl, Error> {
    store
        .find_instance(name_or_url)?
        .ok_or_else(|| Cause::UnknownInstance(name_or_url.to_owned()).into())
}

/// Parses a lifetime in days: ASCII digits with single `_` between them, an optional
/// sign and surrounding whitespace, within the range of `u32`.
fn parse_lifetime(text: &str) -> Option<u32> {
    let text = text.trim();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let well_formed = digits
        .split('_')
        .all(|group| !group.is_empty() && group.bytes().all(|byte| byte.is_ascii_digit()));
    if !well_formed {
        return None;
    }
    let days = digits.replace('_', "").parse::<u32>().ok()?;
    if negative && days != 0 {
        return None;
    }
    Some(days)
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN the text of a lifetime
    /// WHEN it is parsed
    /// THEN ASCII digits with an optional sign, surrounding whitespace and single `_`
    /// give their value in the range of `u32`, and any other text gives none.
    #[parameterized(
        plain = { "30", Some(30) },
        whitespace_and_sign = { " +30 ", Some(30) },
        underscore = { "1_000", Some(1000) },
        negative_zero = { "-0", Some(0) },
        largest = { "4294967295", Some(u32::MAX) },
        negative = { "-5", None },
        too_large = { "4294967296", None },
        leading_underscore = { "_1", None },
        double_underscore = { "1__0", None },
        trailing_underscore = { "1_", None },
        sign_alone = { "+", None },
        two_signs = { "+-1", None },
        decimal = { "30.0", None },
        non_ascii_digit = { "\u{663}", None },
    )]
    fn a_lifetime_is_parsed_from_ascii_digits(text: &str, expected: Option<u32>) {
        assert_eq!(parse_lifetime(text), expected);
    }
}
