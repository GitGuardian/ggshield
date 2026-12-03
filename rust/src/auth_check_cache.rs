use std::fs::remove_file;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use gg_fs::{WriteOptions, create_dir_all, read_to_string, write_with};
use gitguardian_api::models::server_metadata::ServerMetadata;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::scan_pipeline::ScanLimits;
use crate::utils::now;

/// The name of the cache file, which the Python ggshield reads and writes too.
const FILE_NAME: &str = "auth_check.yaml";

/// How long a check stays valid, in seconds.
const TTL_SECONDS: u64 = 300;

/// What a successful check of a token found: the scopes of the token and what the
/// instance reports about itself. A field that was not fetched is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthCheck {
    /// The scopes of the token.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// The version of the secrets engine of the instance.
    #[serde(default)]
    pub secrets_engine_version: Option<String>,
    /// The size of the largest request body that the instance accepts, in bytes.
    #[serde(default)]
    pub maximum_payload_size: Option<usize>,
    /// The limits of the instance for the documents of a scan request.
    #[serde(default)]
    pub secret_scan_preferences: Option<ScanPreferences>,
    /// The messages of the instance that tell how to remediate a secret.
    #[serde(default)]
    pub remediation_messages: Option<RemediationMessages>,
}

/// The limits of an instance for the documents of a scan request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanPreferences {
    /// The size of the largest document, in bytes.
    pub maximum_document_size: usize,
    /// The largest number of documents in one request.
    pub maximum_documents_per_scan: usize,
}

/// The messages of an instance that tell how to remediate a secret, by Git hook.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationMessages {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_push: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_receive: Option<String>,
}

impl AuthCheck {
    /// Returns the scan limits of the instance, with the default of each limit that
    /// the check does not hold.
    pub fn limits(&self) -> ScanLimits {
        let default = ScanLimits::default();
        let preferences = self.secret_scan_preferences;
        ScanLimits {
            maximum_document_size: preferences
                .map_or(default.maximum_document_size, |preferences| {
                    preferences.maximum_document_size
                }),
            maximum_documents_per_scan: preferences
                .map_or(default.maximum_documents_per_scan, |preferences| {
                    preferences.maximum_documents_per_scan
                }),
            maximum_payload_size: self
                .maximum_payload_size
                .unwrap_or(default.maximum_payload_size),
        }
    }
}

impl From<&ServerMetadata> for AuthCheck {
    /// Returns what `metadata` reports about its instance, without scopes and
    /// without the version of the secrets engine.
    fn from(metadata: &ServerMetadata) -> Self {
        let preferences = metadata.secret_scan_preferences;
        let messages = &metadata.remediation_messages;
        let remediation_messages = if messages.is_empty() {
            None
        } else {
            Some(RemediationMessages {
                pre_commit: messages.get("pre_commit").cloned(),
                pre_push: messages.get("pre_push").cloned(),
                pre_receive: messages.get("pre_receive").cloned(),
            })
        };
        Self {
            scopes: None,
            secrets_engine_version: None,
            maximum_payload_size: Some(metadata.maximum_payload_size() as usize),
            secret_scan_preferences: Some(ScanPreferences {
                maximum_document_size: preferences.maximum_document_size as usize,
                maximum_documents_per_scan: preferences.maximum_documents_per_scan as usize,
            }),
            remediation_messages,
        }
    }
}

/// The content of the cache file: one check, for one instance and one token.
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    /// The hash of the instance and the token of the check.
    key_hash: String,
    /// When the check stops being valid, in seconds since the Unix epoch.
    expires_at: u64,
    #[serde(flatten)]
    check: AuthCheck,
}

/// Keeps the last successful check of a token on disk for five minutes, in the
/// file and the format of the Python ggshield, so that both share their checks.
///
/// Errors are logged only: a failed load is a miss, and a failed store is dropped.
#[derive(Debug)]
pub struct AuthCheckCache {
    /// The cache file.
    path: PathBuf,
}

impl AuthCheckCache {
    /// Returns the cache in `directory`.
    pub fn new(directory: &Path) -> Self {
        Self {
            path: directory.join(FILE_NAME),
        }
    }

    /// Returns the check stored for the instance at `api_url` and `token`, or `None`
    /// if there is none or it is no longer valid.
    pub fn load(&self, api_url: &str, token: &str) -> Option<AuthCheck> {
        let raw = match read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(error) => {
                if error.kind() != ErrorKind::NotFound {
                    warn!("the auth check cache could not be read: {error}");
                }
                return None;
            }
        };
        let entry: Entry = serde_yaml_ng::from_str(&raw)
            .inspect_err(|error| {
                warn!("{}: invalid auth check cache: {error}", self.path.display())
            })
            .ok()?;
        if entry.key_hash == key_hash(api_url, token) && entry.expires_at as f64 >= now() {
            Some(entry.check)
        } else {
            None
        }
    }

    /// Records `check` for the instance at `api_url` and `token`, in place of the
    /// check stored before. The file is readable by its owner only.
    pub fn store(&self, api_url: &str, token: &str, check: &AuthCheck) {
        let entry = Entry {
            key_hash: key_hash(api_url, token),
            expires_at: now() as u64 + TTL_SECONDS,
            check: check.clone(),
        };
        if let Some(directory) = self.path.parent()
            && let Err(error) = create_dir_all(directory)
        {
            warn!("the auth check cache could not be written: {error}");
            return;
        }
        let options = WriteOptions {
            durable: false,
            ..WriteOptions::private()
        };
        if let Ok(yaml) = serde_yaml_ng::to_string(&entry)
            && let Err(error) = write_with(&self.path, yaml, &options)
        {
            warn!("the auth check cache could not be written: {error}");
        }
    }

    /// Removes the stored check, so that a rejected token is checked again.
    pub fn invalidate(&self) {
        if let Err(error) = remove_file(&self.path)
            && error.kind() != ErrorKind::NotFound
        {
            warn!("the auth check cache could not be removed: {error}");
        }
    }
}

/// Returns the hash that identifies the instance at `api_url` and `token` in the
/// cache file.
fn key_hash(api_url: &str, token: &str) -> String {
    format!("{:x}", Sha256::digest(format!("{api_url}\0{token}")))
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;

    const API_URL: &str = "https://api.gitguardian.com";
    const TOKEN: &str = "token";

    /// GIVEN a cache file as the Python ggshield writes it
    /// WHEN the check is loaded
    /// THEN it is found only for its instance and token, and only until it expires.
    #[parameterized(
        same_instance_and_token = { API_URL, TOKEN, 60.0, true },
        other_token = { API_URL, "other", 60.0, false },
        other_instance = { "https://api.example.com", TOKEN, 60.0, false },
        expired = { API_URL, TOKEN, -60.0, false },
    )]
    fn a_python_check_is_found_for_its_instance_and_token_until_it_expires(
        api_url: &str,
        token: &str,
        offset: f64,
        found: bool,
    ) {
        let directory = tempdir().expect("tempdir");
        let yaml = format!(
            "expires_at: {}\n\
             key_hash: {}\n\
             maximum_payload_size: 5242880\n\
             remediation_messages:\n\
             \x20 pre_commit: commit message\n\
             \x20 pre_push: push message\n\
             \x20 pre_receive: receive message\n\
             scopes:\n\
             - incidents:read\n\
             - scan\n\
             secret_scan_preferences:\n\
             \x20 maximum_document_size: 524288\n\
             \x20 maximum_documents_per_scan: 4\n\
             secrets_engine_version: 2.99.0\n",
            (now() + offset) as u64,
            key_hash(API_URL, TOKEN),
        );
        write(directory.path().join(FILE_NAME), yaml).expect("write");

        let check = AuthCheckCache::new(directory.path()).load(api_url, token);

        assert_eq!(check.is_some(), found);
        if let Some(check) = check {
            assert_eq!(
                check.scopes,
                Some(vec!["incidents:read".to_string(), "scan".to_string()])
            );
            assert_eq!(check.secrets_engine_version.as_deref(), Some("2.99.0"));
            assert_eq!(
                check.limits(),
                ScanLimits {
                    maximum_document_size: 524_288,
                    maximum_documents_per_scan: 4,
                    maximum_payload_size: 5_242_880,
                }
            );
        }
    }

    /// GIVEN a stored check
    /// WHEN it is loaded, and loaded again after the cache was invalidated
    /// THEN the first load returns the check and the second returns none.
    #[test]
    fn a_stored_check_is_found_until_the_cache_is_invalidated() {
        let directory = tempdir().expect("tempdir");
        let cache = AuthCheckCache::new(directory.path());
        let check = AuthCheck {
            scopes: Some(vec!["scan".to_string()]),
            secrets_engine_version: Some("2.99.0".to_string()),
            maximum_payload_size: Some(2_621_440),
            secret_scan_preferences: Some(ScanPreferences {
                maximum_document_size: 1_048_576,
                maximum_documents_per_scan: 20,
            }),
            remediation_messages: None,
        };

        cache.store(API_URL, TOKEN, &check);
        let stored = cache.load(API_URL, TOKEN);
        cache.invalidate();

        assert_eq!(stored, Some(check));
        assert_eq!(cache.load(API_URL, TOKEN), None);
    }
}
