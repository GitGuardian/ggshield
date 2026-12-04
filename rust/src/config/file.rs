//! Parse configuration options in gitguardian YAML config files.
//! This reads both project as well as user-scoped configuration files.
use std::env::current_dir;
use std::path::PathBuf;

use gg_fs::locations::{Dir, Locations, project_root};
use gg_fs::read_to_string;
use serde::de::DeserializeOwned;
use serde_yaml_ng::{Value, from_str, from_value};

use crate::config::ConfigError;
use crate::error::Error;

const FILE_NAMES: [&str; 3] = [".gitguardian", ".gitguardian.yml", ".gitguardian.yaml"];

/// The keys that a version 2 config file can hold at its root.
const ROOT_KEYS: [&str; 12] = [
    "version",
    "instance",
    "exit_zero",
    "verbose",
    "insecure",
    "allow_self_signed",
    "max_commits_for_hook",
    "api_timeout",
    "secret",
    "debug",
    "endpoint_registration",
    "ignore_known_secrets",
];

/// The keys that a version 2 config file can hold in `secret`.
const SECRET_KEYS: [&str; 12] = [
    "show_secrets",
    "ignored_detectors",
    "ignored_matches",
    "ignored_paths",
    "ignore_known_secrets",
    "with_incident_details",
    "all_secrets",
    "prereceive_remediation_message",
    "source_uuid",
    "fail_on_server_error",
    "filename_only",
    "ai_hook_failure_policy",
];

#[derive(Debug, Clone, PartialEq)]
pub struct ConfigFile {
    path: PathBuf,
    content: Value,
}

impl ConfigFile {
    pub fn local() -> Result<Option<Self>, Error> {
        let Ok(directory) = current_dir() else {
            return Ok(None);
        };
        let root = project_root(&directory).unwrap_or(directory);
        let found = FILE_NAMES
            .iter()
            .map(|name| root.join(name))
            .find(|path| path.is_file());
        match found {
            Some(path) => Self::read(path).map(Some),
            None => Ok(None),
        }
    }

    pub fn global() -> Result<Option<Self>, Error> {
        let Ok(home) = Locations::current().dir(Dir::Home) else {
            return Ok(None);
        };
        let found = FILE_NAMES
            .iter()
            .map(|name| home.join(name))
            .find(|path| path.is_file());
        match found {
            Some(path) => Self::read(path).map(Some),
            None => Ok(None),
        }
    }

    pub fn read(path: PathBuf) -> Result<Self, Error> {
        let text = read_to_string(&path)?;
        match from_str(&text) {
            Ok(content) => Ok(Self { path, content }),
            Err(source) => Err(ConfigError::Parse { path, source }.into()),
        }
    }

    pub fn text(&self, key: &str) -> Option<String> {
        match self.get(key)? {
            Value::String(text) => Some(text.clone()),
            Value::Bool(flag) => Some(flag.to_string()),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        }
    }

    pub fn flag(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }

    pub fn list<T: DeserializeOwned>(&self, key: &str) -> Result<Vec<T>, Error> {
        let Some(value) = self.get(key).filter(|value| !value.is_null()) else {
            return Ok(Vec::new());
        };
        match from_value(value.clone()) {
            Ok(list) => Ok(list),
            Err(source) => Err(Error::from(ConfigError::Parse {
                path: self.path.clone(),
                source,
            })
            .context(self.location(key))),
        }
    }

    pub fn location(&self, key: &str) -> String {
        format!("{key} in {}", self.path.display())
    }

    /// Returns the warnings about the keys of the file: keys written with dashes,
    /// the deprecated `allow_self_signed` key, and keys that ggshield does not know.
    pub fn warnings(&self) -> Vec<String> {
        let path = self.path.display();
        let root_keys = keys(Some(&self.content));
        let secret_keys = keys(self.get("secret"));
        let mut dash_keys: Vec<&str> = root_keys
            .iter()
            .chain(&secret_keys)
            .copied()
            .filter(|key| key.contains('-'))
            .collect();
        dash_keys.sort_unstable();
        dash_keys.dedup();

        let mut warnings = Vec::new();
        for key in dash_keys {
            let new_key = key.replace('-', "_");
            warnings.push(format!(
                "{path}: Config key {key} is deprecated, use {new_key} instead."
            ));
        }
        if self.flag("allow_self_signed") == Some(true) {
            warnings.push(format!(
                "{path}: The 'allow_self_signed' option is deprecated. Use 'insecure: true' instead."
            ));
        }
        for key in root_keys {
            if !ROOT_KEYS.contains(&key.replace('-', "_").as_str()) {
                warnings.push(format!("{path}: Unrecognized key in config: {key}"));
            }
        }
        for key in secret_keys {
            if !SECRET_KEYS.contains(&key.replace('-', "_").as_str()) {
                warnings.push(format!("{path}: Unrecognized key in config: secret.{key}"));
            }
        }
        warnings
    }

    fn get(&self, key: &str) -> Option<&Value> {
        key.split('.').try_fold(&self.content, |value, name| {
            value.get(name).or_else(|| {
                value.as_mapping()?.iter().find_map(|(candidate, found)| {
                    (candidate.as_str()?.replace('-', "_") == name).then_some(found)
                })
            })
        })
    }

    /// Returns the file if it is a version 2 config, with `insecure` set if
    /// `allow_self_signed` is. Fails for any other version.
    pub(super) fn check_version(self) -> Result<Self, Error> {
        if self.content.is_null() {
            return Ok(self);
        }
        let version = match self.get("version") {
            None => Ok(1),
            Some(version) => from_value::<i64>(version.clone()),
        };
        match version {
            Ok(2) => {
                let allow_self_signed = self.flag("allow_self_signed") == Some(true);
                let mut content = self.content;
                if allow_self_signed && let Some(root) = content.as_mapping_mut() {
                    root.insert("insecure".into(), true.into());
                }
                Ok(Self {
                    content,
                    path: self.path,
                })
            }
            Ok(other) => Err(Error::from(ConfigError::UnsupportedVersion(other))
                .context(self.location("version"))),
            Err(source) => Err(Error::from(ConfigError::Parse {
                path: self.path.clone(),
                source,
            })
            .context(self.location("version"))),
        }
    }
}

/// Returns the keys of `value` that are text, if `value` is a mapping.
fn keys(value: Option<&Value>) -> Vec<&str> {
    let Some(mapping) = value.and_then(Value::as_mapping) else {
        return Vec::new();
    };
    mapping.keys().filter_map(Value::as_str).collect()
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::error::Cause;

    fn read(yaml: &str) -> Result<ConfigFile, Error> {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(".gitguardian.yaml");
        write(&path, yaml).expect("write");
        ConfigFile::read(path).and_then(ConfigFile::check_version)
    }

    /// GIVEN config files with `version: 1` and without a `version` key
    /// WHEN they are read
    /// THEN both are refused as version 1.
    #[test]
    fn a_file_without_version_2_is_refused() {
        for yaml in [
            "version: 1\npaths-ignore: [vendor/**]\n",
            "secret:\n  show_secrets: true\n",
        ] {
            let error = read(yaml).expect_err("version 1");
            assert!(matches!(
                error.cause(),
                Cause::Config(ConfigError::UnsupportedVersion(1))
            ));
        }
    }

    /// GIVEN a config file with `allow-self-signed: true` and `insecure: false`
    /// WHEN it is read
    /// THEN `insecure` is set.
    #[test]
    fn allow_self_signed_sets_insecure() {
        let file = read("version: 2\ninsecure: false\nallow-self-signed: true\n").expect("file");

        assert_eq!(file.flag("insecure"), Some(true));
    }

    /// GIVEN a version 2 config file
    /// WHEN its warnings are read
    /// THEN they name the keys with dashes, `allow_self_signed` and the unknown keys.
    #[parameterized(
        known_keys = {
            "version: 2\ninsecure: true\nsecret:\n  show_secrets: true\n",
            &[],
        },
        dash_keys = {
            "version: 2\nexit-zero: true\nsecret:\n  show-secrets: true\n",
            &[
                "Config key exit-zero is deprecated, use exit_zero instead.",
                "Config key show-secrets is deprecated, use show_secrets instead.",
            ],
        },
        allow_self_signed = {
            "version: 2\nallow_self_signed: true\n",
            &["The 'allow_self_signed' option is deprecated. Use 'insecure: true' instead."],
        },
        unknown_keys = {
            "version: 2\nunknown: 1\nsecret:\n  other: 1\n",
            &[
                "Unrecognized key in config: unknown",
                "Unrecognized key in config: secret.other",
            ],
        },
    )]
    fn warnings_name_the_keys(yaml: &str, expected: &[&str]) {
        let file = read(yaml).expect("file");

        let expected: Vec<String> = expected
            .iter()
            .map(|warning| format!("{}: {warning}", file.path.display()))
            .collect();
        assert_eq!(file.warnings(), expected);
    }
}
