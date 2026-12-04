//! Parse configuration options in gitguardian YAML config files.
//! This reads both project as well as user-scoped configuration files.
use std::collections::BTreeSet;
use std::env::current_dir;
use std::path::PathBuf;

use gg_fs::locations::{Dir, Locations, project_root};
use gg_fs::read_to_string;
use serde::de::DeserializeOwned;
use serde_yaml_ng::{Mapping, Value, from_str, from_value};

use crate::config::ConfigError;
use crate::error::Error;

const FILE_NAMES: [&str; 3] = [".gitguardian", ".gitguardian.yml", ".gitguardian.yaml"];

#[derive(Debug, Clone, PartialEq)]
pub struct ConfigFile {
    path: PathBuf,
    content: Value,
    /// What the user should know about how the file was read, such as a deprecated
    /// key. `check_version` fills it.
    warnings: Vec<String>,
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
            Ok(content) => Ok(Self {
                path,
                content,
                warnings: Vec::new(),
            }),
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

    fn get(&self, key: &str) -> Option<&Value> {
        key.split('.').try_fold(&self.content, |value, name| {
            value.get(name).or_else(|| {
                value.as_mapping()?.iter().find_map(|(candidate, found)| {
                    (candidate.as_str()?.replace('-', "_") == name).then_some(found)
                })
            })
        })
    }

    /// What the user should know about how the file was read.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Returns the file if it is a version 2 config, with a root
    /// `ignore_known_secrets` read under `secret` and `allow_self_signed` read as
    /// `insecure`. Keys with dashes, which `get` reads under their names with
    /// underscores, and `allow_self_signed` get deprecation warnings, kept in the
    /// file's warnings. Fails for any other version.
    pub(super) fn check_version(self) -> Result<Self, Error> {
        if self.content.is_null() {
            return Ok(self);
        }
        let mut warnings = Vec::new();
        let version = match self.get("version") {
            None => Ok(1),
            Some(version) => from_value::<i64>(version.clone()),
        };
        match version {
            Ok(2) => {
                let mut content = self.content;
                for key in dash_keys(&content) {
                    warnings.push(format!(
                        "{}: Config key {key} is deprecated, use {} instead.",
                        self.path.display(),
                        key.replace('-', "_")
                    ));
                }
                fix_ignore_known_secrets(&mut content);
                if fix_allow_self_signed(&mut content) {
                    warnings.push(format!(
                        "{}: The 'allow_self_signed' option is deprecated. Use 'insecure: true' \
                         instead.",
                        self.path.display()
                    ));
                }
                Ok(Self {
                    content,
                    path: self.path,
                    warnings,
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

/// Returns the key of `mapping` named `name`, or else the same name with dashes
/// instead of underscores.
fn key_of(mapping: &Mapping, name: &str) -> Option<Value> {
    if mapping.contains_key(name) {
        return Some(name.into());
    }
    mapping
        .keys()
        .find(|key| {
            key.as_str()
                .is_some_and(|key| key.replace('-', "_") == name)
        })
        .cloned()
}

/// Removes the value of `name`, written with underscores or with dashes.
fn remove(mapping: &mut Mapping, name: &str) -> Option<Value> {
    mapping.remove(key_of(mapping, name)?)
}

/// Whether `mapping` has `name`, written with underscores or with dashes.
fn contains(mapping: &Mapping, name: &str) -> bool {
    key_of(mapping, name).is_some()
}

/// Returns the keys with dashes, at any depth, sorted.
fn dash_keys(value: &Value) -> BTreeSet<String> {
    match value {
        Value::Mapping(mapping) => mapping
            .iter()
            .flat_map(|(key, child)| {
                let own = key
                    .as_str()
                    .filter(|key| key.contains('-'))
                    .map(str::to_owned);
                own.into_iter().chain(dash_keys(child))
            })
            .collect(),
        Value::Sequence(items) => items.iter().flat_map(dash_keys).collect(),
        _ => BTreeSet::new(),
    }
}

/// Moves a root `ignore_known_secrets` under `secret`, where it belongs. A value
/// already under `secret` wins.
fn fix_ignore_known_secrets(content: &mut Value) {
    const KEY: &str = "ignore_known_secrets";
    let Some(root) = content.as_mapping_mut() else {
        return;
    };
    let Some(value) = remove(root, KEY).filter(|value| !value.is_null()) else {
        return;
    };
    let secret = root
        .entry("secret".into())
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if let Some(secret) = secret.as_mapping_mut()
        && !contains(secret, KEY)
    {
        secret.insert(KEY.into(), value);
    }
}

/// Reads `allow_self_signed: true` as `insecure: true`, and returns whether it did.
fn fix_allow_self_signed(content: &mut Value) -> bool {
    if let Some(root) = content.as_mapping_mut()
        && let Some(insecure) = remove(root, "allow_self_signed")
        && insecure.as_bool() == Some(true)
    {
        root.insert("insecure".into(), insecure);
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::error::Cause;

    const ALLOW_SELF_SIGNED: &str =
        "The 'allow_self_signed' option is deprecated. Use 'insecure: true' instead.";

    fn read(yaml: &str) -> Result<ConfigFile, Error> {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(".gitguardian.yaml");
        write(&path, yaml).expect("write");
        ConfigFile::read(path).and_then(ConfigFile::check_version)
    }

    /// GIVEN a version 2 config file with `ignore_known_secrets` at the root, with or
    /// without dashes, and with or without a value under `secret`
    /// WHEN it is read
    /// THEN the root value is read under `secret`, unless `secret` has its own.
    #[parameterized(
        root = { "ignore_known_secrets: true\n", Some(true) },
        root_with_dashes = { "ignore-known-secrets: true\n", Some(true) },
        next_to_other_secret_keys = {
            "ignore_known_secrets: true\nsecret:\n  show_secrets: true\n",
            Some(true)
        },
        secret_wins = {
            "ignore_known_secrets: true\nsecret:\n  ignore_known_secrets: false\n",
            Some(false)
        },
        secret_with_dashes_wins = {
            "ignore_known_secrets: true\nsecret:\n  ignore-known-secrets: false\n",
            Some(false)
        },
        absent = { "exit_zero: true\n", None },
    )]
    fn ignore_known_secrets_at_the_root_is_read_under_secret(yaml: &str, expected: Option<bool>) {
        let file = read(&format!("version: 2\n{yaml}")).expect("version 2");

        assert_eq!(file.flag("secret.ignore_known_secrets"), expected);
        assert_eq!(file.flag("ignore_known_secrets"), None);
    }

    /// GIVEN a version 2 config file with keys written with dashes, at the root, nested,
    /// in a list, and next to the same key written with underscores
    /// WHEN it is read
    /// THEN each key is read under its name with underscores, the key written with
    /// underscores wins, and each key with dashes gets one warning, in alphabetical
    /// order.
    #[test]
    fn keys_with_dashes_are_read_with_underscores() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(".gitguardian.yaml");
        let yaml = "version: 2\n\
                    exit-zero: true\n\
                    max-commits-for-hook: 10\n\
                    max_commits_for_hook: 20\n\
                    secret:\n  show-secrets: true\n  ignored-matches:\n  - match-name: x\n";
        write(&path, yaml).expect("write");

        let file = ConfigFile::read(path.clone())
            .and_then(ConfigFile::check_version)
            .expect("version 2");

        assert_eq!(file.flag("exit_zero"), Some(true));
        assert_eq!(file.text("max_commits_for_hook").as_deref(), Some("20"));
        assert_eq!(file.flag("secret.show_secrets"), Some(true));
        let matches: Vec<Mapping> = file.list("secret.ignored_matches").expect("list");
        assert_eq!(matches.len(), 1);
        let expected: Vec<String> = [
            ("exit-zero", "exit_zero"),
            ("ignored-matches", "ignored_matches"),
            ("match-name", "match_name"),
            ("max-commits-for-hook", "max_commits_for_hook"),
            ("show-secrets", "show_secrets"),
        ]
        .iter()
        .map(|(old, new)| {
            format!(
                "{}: Config key {old} is deprecated, use {new} instead.",
                path.display()
            )
        })
        .collect();
        assert_eq!(file.warnings(), expected);
    }

    /// GIVEN a version 2 config file with `allow_self_signed` set to true or false
    /// WHEN it is read
    /// THEN a true value is read as `insecure`, with a deprecation warning that names
    /// the file, and a false value is dropped without a warning. Written with dashes,
    /// the key also gets the warning of keys with dashes.
    #[parameterized(
        enabled = { "allow_self_signed: true", Some(true), &[ALLOW_SELF_SIGNED] },
        enabled_with_dashes = {
            "allow-self-signed: true",
            Some(true),
            &[
                "Config key allow-self-signed is deprecated, use allow_self_signed instead.",
                ALLOW_SELF_SIGNED,
            ]
        },
        disabled = { "allow_self_signed: false", None, &[] },
    )]
    fn allow_self_signed_is_read_as_insecure(
        line: &str,
        insecure: Option<bool>,
        expected: &[&str],
    ) {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(".gitguardian.yaml");
        write(&path, format!("version: 2\n{line}\n")).expect("write");

        let file = ConfigFile::read(path.clone())
            .and_then(ConfigFile::check_version)
            .expect("version 2");

        assert_eq!(file.flag("insecure"), insecure);
        let expected: Vec<String> = expected
            .iter()
            .map(|warning| format!("{}: {warning}", path.display()))
            .collect();
        assert_eq!(file.warnings(), expected);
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
}
