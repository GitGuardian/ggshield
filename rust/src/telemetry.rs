//! What ggshield reports about itself with each API request: its user agent, the
//! command, the machine and the settings of the command.
//!
//! This module owns the names of the reported values and how they are sent. A
//! command builds one [`Telemetry`] and the API client sends it with every request.
//! What describes the input of one scan is not here: the scanner sends it from
//! [`crate::scan_pipeline::ScanInput::metadata`], with [`to_headers`].

use gg_machine_info::{Hostname, MachineId, OperatingSystem, User};
use gitguardian_api::http::{HeaderMap, HeaderName};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::cli::CommandInfo;
use crate::config::{Config, Setting, Sources};
use crate::error::Error;
use crate::scan_pipeline::{AiHookFailurePolicy, SecretScanConfig};
use crate::utils::latin1_header_value;

/// The value reported for an operating system version or a user name that is not
/// known.
const UNKNOWN: &str = "unknown";

/// The variables that tell that the command runs on a CI runner.
pub const CI_VARIABLES: [&str; 14] = [
    "CI",
    "CODEBUILD_BUILD_ID",
    "TEAMCITY_VERSION",
    "bamboo_buildNumber",
    "GITLAB_CI",
    "GITHUB_ACTIONS",
    "TRAVIS",
    "JENKINS_HOME",
    "JENKINS_URL",
    "CIRCLECI",
    "BITBUCKET_COMMIT",
    "HARNESS_BUILD_ID",
    "DRONE",
    "BUILD_BUILDID",
];

/// What a command reports with each of its API requests. Each field is one header,
/// and its `serde` name is the name of the header.
#[derive(Debug, Clone, Serialize)]
pub struct Telemetry {
    /// The name and the version of ggshield, followed by the integration that runs
    /// it, if `GG_USER_AGENT` names one.
    #[serde(rename = "User-Agent")]
    user_agent: String,
    #[serde(rename = "GGShield-Version")]
    version: &'static str,
    #[serde(rename = "GGShield-Command-Id")]
    command_id: Uuid,
    #[serde(rename = "GGShield-Command-Path")]
    command_path: String,
    #[serde(rename = "GGShield-OS-Name")]
    os_name: String,
    #[serde(rename = "GGShield-OS-Version")]
    os_version: String,
    /// The identifier of the machine, if it can be determined.
    #[serde(rename = "GGShield-Machine-Id")]
    machine_id: Option<String>,
    #[serde(rename = "GGShield-Machine-Username")]
    machine_username: String,
    /// The secret scan settings, for a command that scans for secrets.
    scan_options: Option<ScanOptions>,
}

impl Telemetry {
    /// Returns the telemetry of `command`, with the version of ggshield, the
    /// integration of `config`, the operating system, the machine and the user.
    pub fn new(command: &CommandInfo, config: &Config) -> Self {
        let OperatingSystem { id, version, .. } = OperatingSystem::current();
        let product = concat!(env!("CARGO_PKG_NAME"), "/", env!("GGSHIELD_VERSION"));
        Self {
            user_agent: match config.user_agent.value() {
                Some(integration) => format!("{product} {integration}"),
                None => product.to_owned(),
            },
            version: env!("GGSHIELD_VERSION"),
            command_id: command.id,
            command_path: command.path.clone(),
            os_name: if id == "macos" {
                "darwin".to_owned()
            } else {
                id
            },
            os_version: version.unwrap_or_else(|| UNKNOWN.to_owned()),
            machine_id: Some(MachineId::current().to_string()),
            machine_username: User::current().name.unwrap_or_else(|| UNKNOWN.to_owned()),
            scan_options: None,
        }
    }

    /// Returns the telemetry with `machine_id` as the identifier of the machine. The
    /// API requires the machine of a machine access token with each request of that
    /// token.
    pub fn with_machine_id(self, machine_id: &str) -> Self {
        Self {
            machine_id: Some(machine_id.to_owned()),
            ..self
        }
    }

    /// Returns the telemetry with the secret scan settings `options`.
    pub fn with_scan_options(self, options: ScanOptions) -> Self {
        Self {
            scan_options: Some(options),
            ..self
        }
    }

    /// Returns the telemetry as request headers.
    pub fn headers(&self) -> HeaderMap {
        to_headers(self)
    }
}

/// Whether endpoint registration is on, or why it is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationOptOut {
    /// Nothing turns it off.
    None,
    /// A setting turned it off: `GGSHIELD_NO_ENDPOINT_REGISTRATION`, or
    /// `endpoint_registration: false` in a config file. Holds the name shown to
    /// the user.
    DisabledBy(&'static str),
    /// ggshield runs on a CI runner, which is not an endpoint.
    Ci,
}

/// Returns why endpoint registration is off, if it is. The
/// variable `GGSHIELD_NO_ENDPOINT_REGISTRATION`, when it is not empty, wins over
/// the config key, which wins over the CI detection. The error is an invalid
/// setting.
pub fn registration_opt_out(sources: &Sources) -> Result<RegistrationOptOut, Error> {
    let is_set = |name: &'static str| -> Result<bool, Error> {
        let value = sources.setting::<String, _>(Setting::new().variable(name))?;
        Ok(value.value().is_some_and(|value| !value.is_empty()))
    };
    if is_set("GGSHIELD_NO_ENDPOINT_REGISTRATION")? {
        return Ok(RegistrationOptOut::DisabledBy(
            "GGSHIELD_NO_ENDPOINT_REGISTRATION",
        ));
    }
    let registration = sources.flag(
        Setting::new()
            .key("endpoint_registration")
            .default_value(true),
    );
    if !*registration.value() {
        return Ok(RegistrationOptOut::DisabledBy(
            "endpoint_registration: false",
        ));
    }
    for name in CI_VARIABLES {
        if is_set(name)? {
            return Ok(RegistrationOptOut::Ci);
        }
    }
    Ok(RegistrationOptOut::None)
}

/// Returns the hostname of the machine, which hook commands send with their scan
/// requests so that GitGuardian registers their users. `None` if
/// `GGSHIELD_NO_ENDPOINT_REGISTRATION` is set, if the `endpoint_registration`
/// setting is false, or on a CI runner. The error is an invalid setting.
pub fn machine_hostname(sources: &Sources) -> Result<Option<String>, Error> {
    if registration_opt_out(sources)? != RegistrationOptOut::None {
        return Ok(None);
    }
    let hostname = Hostname::current().map_or_else(|| UNKNOWN.to_owned(), |name| name.to_string());
    Ok(Some(hostname))
}

/// Returns the fields of `data` as request headers, named after the fields. A string
/// is sent as is, any other value as JSON. A field without a value, or with a value
/// that a header cannot hold, is left out.
pub fn to_headers(data: &impl Serialize) -> HeaderMap {
    let Ok(Value::Object(fields)) = serde_json::to_value(data) else {
        return HeaderMap::new();
    };
    fields
        .into_iter()
        .filter_map(|(name, value)| {
            let value = match value {
                Value::Null => return None,
                Value::String(text) => text,
                other => other.to_string(),
            };
            let name = HeaderName::try_from(name).ok()?;
            Some((name, latin1_header_value(&value)?))
        })
        .collect()
}

/// The secret scan settings that a command reports. The fields are the reported
/// values, so that no other setting is sent.
#[derive(Debug, Clone, Serialize)]
pub struct ScanOptions {
    show_secrets: bool,
    ignored_detectors_count: usize,
    ignored_matches_count: usize,
    ignored_paths_count: usize,
    ignore_known_secrets: bool,
    with_incident_details: bool,
    has_prereceive_remediation_message: bool,
    all_secrets: bool,
    source_uuid: Option<Uuid>,
    fail_on_server_error: bool,
    filename_only: bool,
    ai_hook_failure_policy: AiHookFailurePolicy,
}

impl From<&SecretScanConfig> for ScanOptions {
    /// Returns the settings of `config` to report.
    fn from(config: &SecretScanConfig) -> Self {
        Self {
            show_secrets: config.show_secrets,
            ignored_detectors_count: config.ignored_detectors.len(),
            ignored_matches_count: config.ignored_matches.len(),
            ignored_paths_count: config.ignored_paths.len(),
            ignore_known_secrets: config.ignore_known_secrets,
            with_incident_details: config.with_incident_details,
            has_prereceive_remediation_message: !config.prereceive_remediation_message.is_empty(),
            all_secrets: config.all_secrets,
            source_uuid: config.source_uuid,
            fail_on_server_error: config.fail_on_server_error,
            filename_only: config.filename_only,
            ai_hook_failure_policy: config.ai_hook_failure_policy,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::utils::test_utils::secret_config;

    /// GIVEN a secret config with ignore lists, a remediation message and flags
    /// WHEN its scan options are built
    /// THEN they hold the counts of the lists, with the default ignored paths,
    /// whether a message is set, and the flags.
    #[test]
    fn scan_options_report_counts_and_flags() {
        let config = secret_config(
            "version: 2\nsecret:\n  ignored_detectors: [AWS Keys]\n  ignored_paths: [vendor/**]\n  \
             ignored_matches:\n  - name: token\n    match: abcdef\n  \
             prereceive_remediation_message: remove the secret\n  \
             fail_on_server_error: false\n  ai_hook_failure_policy: block\n",
            &["--show-secrets", "-b", "Generic Password"],
        );

        let options = serde_json::to_value(ScanOptions::from(&config)).expect("JSON");

        assert_eq!(
            options,
            json!({
                "show_secrets": true,
                "ignored_detectors_count": 2,
                "ignored_matches_count": 1,
                "ignored_paths_count": 14,
                "ignore_known_secrets": false,
                "with_incident_details": false,
                "has_prereceive_remediation_message": true,
                "all_secrets": false,
                "source_uuid": null,
                "fail_on_server_error": false,
                "filename_only": false,
                "ai_hook_failure_policy": "block",
            })
        );
    }

    /// GIVEN data with a string, a nested structure and a field without a value
    /// WHEN it is turned into headers
    /// THEN the string is sent as is, the structure as JSON, and the field without
    /// a value has no header.
    #[test]
    fn fields_become_headers() {
        #[derive(Serialize)]
        struct Nested {
            count: usize,
        }
        #[derive(Serialize)]
        struct Data {
            #[serde(rename = "GGShield-Text")]
            text: &'static str,
            nested: Nested,
            missing: Option<String>,
        }
        let data = Data {
            text: "docset",
            nested: Nested { count: 2 },
            missing: None,
        };

        let headers = to_headers(&data);

        let mut found: Vec<(&str, &[u8])> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
            .collect();
        found.sort();
        let expected: Vec<(&str, &[u8])> =
            vec![("ggshield-text", b"docset"), ("nested", br#"{"count":2}"#)];
        assert_eq!(found, expected);
    }
}
