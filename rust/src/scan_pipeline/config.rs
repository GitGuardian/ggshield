use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::str::FromStr;

use clap::ValueEnum;
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Mapping;
use uuid::Uuid;

use crate::config::Config;

/// The format of a scan report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
    Sarif,
}

/// The patterns of the paths that no secret scan reads, whatever the settings are.
pub const DEFAULT_IGNORED_PATHS: [&str; 13] = [
    "**/.git/*/**/*",
    "**/.pytest_cache/**/*",
    "**/.mypy_cache/**/*",
    "**/.venv/**/*",
    "**/.eggs/**/*",
    "**/.eggs-info/**/*",
    "**/vendor/**/*",
    "**/vendors/**/*",
    "**/node_modules/**/*",
    "top-1000.txt*",
    "**/*.storyboard*",
    "**/*.xib",
    "**/*.mdx*",
];

/// What `secret scan ai-hook` does with an event it cannot scan.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AiHookFailurePolicy {
    #[default]
    Allow,
    Block,
}

#[derive(Debug, thiserror::Error)]
#[error("the AI hook failure policy must be 'allow' or 'block'")]
pub struct InvalidAiHookFailurePolicy;

impl FromStr for AiHookFailurePolicy {
    type Err = InvalidAiHookFailurePolicy;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "allow" => Ok(Self::Allow),
            "block" => Ok(Self::Block),
            _ => Err(InvalidAiHookFailurePolicy),
        }
    }
}

/// A secret to ignore, as listed in a config file or in `.cache_ggshield`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct IgnoredMatch {
    /// A description of the secret.
    #[serde(default)]
    pub name: Option<String>,
    /// The ignore SHA of the secret, or its value.
    #[serde(rename = "match")]
    pub value: String,
}

/// An entry of a list of secrets to ignore, with the keys that ggshield does not know.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct IgnoredMatchEntry {
    #[serde(flatten)]
    pub ignored_match: IgnoredMatch,
    #[serde(flatten)]
    pub unknown_keys: Mapping,
}

/// The settings of a secret scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretScanConfig {
    /// The settings that all commands use.
    pub global: Config,
    /// The format of the report.
    pub output_format: OutputFormat,
    /// The file the report is written to, or `None` for stdout.
    pub output: Option<PathBuf>,
    /// Whether the report shows secrets in clear text.
    pub show_secrets: bool,
    /// The names of the detectors whose secrets are ignored.
    pub ignored_detectors: BTreeSet<String>,
    /// The secrets that are ignored.
    pub ignored_matches: Vec<IgnoredMatch>,
    /// The patterns of the paths that are not scanned.
    pub ignored_paths: BTreeSet<String>,
    /// Whether secrets known by the GitGuardian dashboard are ignored.
    pub ignore_known_secrets: bool,
    /// Whether the report shows the details of the dashboard incidents.
    pub with_incident_details: bool,
    /// Whether ignored secrets are reported with their ignore reason.
    pub all_secrets: bool,
    /// The message pre-receive shows when it rejects a push.
    pub prereceive_remediation_message: String,
    /// The custom source in which the scan creates incidents.
    pub source_uuid: Option<Uuid>,
    /// Whether only the file name of a path is sent to GitGuardian.
    pub filename_only: bool,
    /// Whether the git hook and CI commands fail when GitGuardian cannot scan.
    pub fail_on_server_error: bool,
    /// What the AI hook does with an event it cannot scan.
    pub ai_hook_failure_policy: AiHookFailurePolicy,
    /// The size of the largest document, in bytes, instead of the instance's limit.
    pub maximum_document_size: Option<NonZeroUsize>,
    /// The largest number of documents in one request, instead of the instance's limit.
    pub maximum_documents_per_scan: Option<NonZeroUsize>,
    /// The largest number of requests sent in parallel. It is at most the number of
    /// CPUs available to the process.
    pub maximum_workers: NonZeroUsize,
}

impl SecretScanConfig {
    /// Returns the scopes that the token needs for a scan with this config.
    pub fn required_token_scopes(&self) -> Vec<ApiTokenScope> {
        let mut scopes = vec![ApiTokenScope::Scan];
        if self.with_incident_details {
            scopes.push(ApiTokenScope::IncidentsRead);
        }
        if self.source_uuid.is_some() {
            scopes.push(ApiTokenScope::ScanCreateIncidents);
        }
        scopes
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;
    use crate::utils::test_utils::secret_config;

    /// GIVEN secret scan settings that do or do not need extra token scopes
    /// WHEN the required token scopes are computed
    /// THEN `scan` is always required, and each extra scope only with its setting.
    #[parameterized(
        plain_scan = { &[], &[ApiTokenScope::Scan] },
        source = {
            &["--source-uuid", "8a8c5b0e-4c1f-4e2b-9a43-3f6f2f1d7c11"],
            &[ApiTokenScope::Scan, ApiTokenScope::ScanCreateIncidents]
        },
    )]
    fn token_scopes_follow_the_settings(arguments: &[&str], expected: &[ApiTokenScope]) {
        let config = secret_config("version: 2\n", arguments);

        assert_eq!(config.required_token_scopes(), expected);
    }
}
