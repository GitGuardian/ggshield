//! `ggshield config list`: prints the default instance, the global token lifetime and
//! the instances of `auth_config.yaml`.

use std::fmt::{self, Display, Formatter};

use clap::{ArgAction, Args};
use gg_credential_store::{AccountToken, StoredInstance};
use serde::Serialize;

use crate::error::Error;
use crate::exit_code::ExitCode;
use crate::output::{Format, FormatArgs, Output};
use crate::scan_pipeline::censor_string;
use crate::services::Services;

/// The value of each account field of an instance without an account.
const NOT_SET: &str = "not set";

/// The arguments of `ggshield config list`.
#[derive(Debug, Args)]
pub struct ListArgs {
    #[command(flatten)]
    format: FormatArgs,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// The result of the command. `Display` is its text form.
#[derive(Serialize)]
struct ConfigData<'config> {
    instances: Vec<InstanceInfo<'config>>,
    global_values: GlobalValues<'config>,
}

/// The settings that do not belong to one instance.
#[derive(Serialize)]
struct GlobalValues<'config> {
    /// The default instance, as the config files give it.
    instance: Option<&'config str>,
    /// In days.
    default_token_lifetime: Option<u32>,
}

/// An instance of `auth_config.yaml` and its account.
#[derive(Serialize)]
struct InstanceInfo<'config> {
    /// The name of the instance, or its URL if the instance has no name.
    instance_name: &'config str,
    /// In days. The global lifetime if the instance sets none.
    default_token_lifetime: Option<u32>,
    workspace_id: WorkspaceId,
    url: &'config str,
    /// The censored token, or where it is stored.
    token: String,
    token_name: &'config str,
    /// The expiry date as local time in the offset of the file, followed by `Z`, or `never`.
    expiry: String,
}

/// The workspace ID of the account, or `not set` if the instance has no account.
#[derive(Serialize)]
#[serde(untagged)]
enum WorkspaceId {
    Id(u64),
    NotSet(&'static str),
}

/// Runs `ggshield config list`. `user_instance` is the `instance` of the config
/// files. Tokens are censored, and those in the credential store of the OS are not read.
pub fn run(
    args: &ListArgs,
    user_instance: Option<&str>,
    services: &Services,
) -> Result<ExitCode, Error> {
    let store = &services.credential_store;
    let default_token_lifetime = store.default_token_lifetime(None)?;
    let instances = store.instances()?;
    let config_data = ConfigData {
        instances: instances
            .iter()
            .map(|instance| InstanceInfo::new(instance, default_token_lifetime))
            .collect(),
        global_values: GlobalValues {
            instance: user_instance,
            default_token_lifetime,
        },
    };
    let output = Output::new(None);
    match args.format.format() {
        Format::Text => output.text(&config_data.to_string())?,
        Format::Json => output.json(&config_data)?,
    }
    Ok(ExitCode::Success)
}

impl<'config> InstanceInfo<'config> {
    /// Returns what the command shows of `instance`. `global_lifetime` is in days.
    fn new(instance: &'config StoredInstance, global_lifetime: Option<u32>) -> Self {
        let instance_name = instance
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(&instance.url);
        let default_token_lifetime = instance
            .default_token_lifetime
            .filter(|days| *days != 0)
            .or(global_lifetime);
        let Some(account) = &instance.account else {
            return Self {
                instance_name,
                default_token_lifetime,
                workspace_id: WorkspaceId::NotSet(NOT_SET),
                url: &instance.url,
                token: NOT_SET.to_owned(),
                token_name: NOT_SET,
                expiry: NOT_SET.to_owned(),
            };
        };
        Self {
            instance_name,
            default_token_lifetime,
            workspace_id: WorkspaceId::Id(account.info.workspace_id),
            url: &instance.url,
            token: match &account.token {
                AccountToken::Cleartext(token) => censor_string(token),
                AccountToken::InOsStore => "stored in keyring".to_owned(),
            },
            token_name: &account.info.name,
            expiry: match account.expire_at {
                // Local time in the offset of the file. The `Z` is written for every offset.
                Some(date) => date.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                None => "never".to_owned(),
            },
        }
    }
}

impl Display for ConfigData<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let GlobalValues {
            instance,
            default_token_lifetime,
        } = &self.global_values;
        writeln!(f, "instance: {}", optional_to_text(instance.as_ref()))?;
        write!(
            f,
            "default_token_lifetime: {}",
            optional_to_text(default_token_lifetime.as_ref())
        )?;
        for instance in &self.instances {
            write!(f, "\n\n{instance}")?;
        }
        Ok(())
    }
}

impl Display for InstanceInfo<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        writeln!(f, "[{}]", self.instance_name)?;
        let lifetime = optional_to_text(self.default_token_lifetime.as_ref());
        writeln!(f, "default_token_lifetime: {lifetime}")?;
        writeln!(f, "workspace_id: {}", self.workspace_id)?;
        writeln!(f, "url: {}", self.url)?;
        writeln!(f, "token: {}", self.token)?;
        writeln!(f, "token_name: {}", self.token_name)?;
        write!(f, "expiry: {}", self.expiry)
    }
}

impl Display for WorkspaceId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => id.fmt(f),
            Self::NotSet(text) => text.fmt(f),
        }
    }
}

/// Returns `value` as text, or the text "None" if there is no value.
fn optional_to_text(value: Option<&impl ToString>) -> String {
    value.map_or_else(|| "None".to_owned(), ToString::to_string)
}
