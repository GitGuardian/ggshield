//! Parse configuration options in gitguardian YAML config files.
//! This reads both project as well as user-scoped configuration files.
use std::collections::BTreeSet;
use std::env::current_dir;
use std::path::PathBuf;

use gg_fs::locations::{Dir, Locations, project_root};
use gg_fs::read_to_string;
use serde::de::DeserializeOwned;
use serde_yaml_ng::{Mapping, Value, from_str, from_value};

use gg_url::{ApiUrl, DashboardUrl, HttpUrl};

use crate::config::{ConfigError, V1_PATH_WARNING, has_v1_path};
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

    /// Returns the file as a version 2 config. In a version 2 file, a root
    /// `ignore_known_secrets` is read under `secret`, and `allow_self_signed` as
    /// `insecure`. A file without `version` is a version 1 file, converted to version
    /// 2. Keys with dashes are read under their names with underscores. The
    /// deprecation warnings, and in a version 2 file those about keys that ggshield
    /// does not know, are kept in the file's warnings. Fails for any other version.
    pub(super) fn check_version(self) -> Result<Self, Error> {
        if self.content.is_null() {
            return Ok(self);
        }
        let mut warnings = Vec::new();
        let version = match self.get("version") {
            None => Ok(None),
            Some(version) => from_value::<i64>(version.clone()).map(Some),
        };
        let location = self.location("version");
        let path = self.path.display();
        let mut content = self.content;
        if matches!(version, Ok(None)) {
            warnings.push(format!(
                "{path} does not declare a `version` value. Add `version: 2` to your config \
                 to prevent ggshield from falling back to the legacy config format."
            ));
        }
        let content = match version {
            Ok(None | Some(1)) => {
                let mut deprecations = vec![format!(
                    "{path} uses a deprecated configuration file format. Run `ggshield \
                     --config-path {path} config migrate` to migrate it to the latest version."
                )];
                let content = convert_v1(content, &mut warnings, &mut deprecations);
                warnings.extend(deprecations);
                content
            }
            Ok(Some(2)) => {
                for key in dash_keys(&content) {
                    warnings.push(format!(
                        "{path}: Config key {key} is deprecated, use {} instead.",
                        key.replace('-', "_")
                    ));
                }
                fix_ignore_known_secrets(&mut content);
                if fix_allow_self_signed(&mut content) {
                    warnings.push(format!(
                        "{path}: The 'allow_self_signed' option is deprecated. Use 'insecure: \
                         true' instead."
                    ));
                }
                for key in keys(Some(&content)) {
                    if !ROOT_KEYS.contains(&key.replace('-', "_").as_str()) {
                        warnings.push(format!("{path}: Unrecognized key in config: {key}"));
                    }
                }
                for key in keys(content.get("secret")) {
                    if !SECRET_KEYS.contains(&key.replace('-', "_").as_str()) {
                        warnings.push(format!("{path}: Unrecognized key in config: secret.{key}"));
                    }
                }
                content
            }
            Ok(Some(other)) => {
                return Err(Error::from(ConfigError::UnsupportedVersion(other)).context(location));
            }
            Err(source) => {
                return Err(Error::from(ConfigError::Parse {
                    path: self.path.clone(),
                    source,
                })
                .context(location));
            }
        };
        Ok(Self {
            content,
            path: self.path,
            warnings,
        })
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

/// Converts a version 1 file to version 2: the keys it knows move to their
/// version 2 place, and the others are dropped. A warning about a `/v1` path goes
/// to `warnings`, and the messages about ignored options to `deprecations`.
fn convert_v1(content: Value, warnings: &mut Vec<String>, deprecations: &mut Vec<String>) -> Value {
    let Value::Mapping(mut v1) = content else {
        return content;
    };
    if let Some(api_url) = remove(&mut v1, "api_url")
        && !contains(&v1, "instance")
    {
        v1.insert("instance".into(), instance_from_api_url(api_url, warnings));
    }
    if contains(&v1, "all_policies") {
        deprecations
            .push("The `all_policies` option has been deprecated and is now ignored.".to_owned());
    }
    if contains(&v1, "ignore_default_excludes") {
        deprecations.push(
            "The `ignore_default_exclude` option has been deprecated and is now ignored."
                .to_owned(),
        );
    }
    let mut secret = Mapping::new();
    if let Some(Value::Sequence(entries)) = remove(&mut v1, "matches_ignore")
        && !entries.is_empty()
    {
        let entries = entries
            .into_iter()
            .map(convert_matches_ignore_entry)
            .collect();
        secret.insert("ignored_matches".into(), Value::Sequence(entries));
    }
    let mut v2 = Mapping::new();
    for (to, from) in [
        ("show_secrets", "show_secrets"),
        ("ignored_detectors", "banlisted_detectors"),
        ("ignored_paths", "paths_ignore"),
    ] {
        if let Some(value) = remove(&mut v1, from) {
            secret.insert(to.into(), value);
        }
    }
    v2.insert("secret".into(), Value::Mapping(secret));
    for (to, from) in [
        ("instance", "instance"),
        ("exit_zero", "exit_zero"),
        ("verbose", "verbose"),
        ("insecure", "allow_self_signed"),
        ("max_commits_for_hook", "max_commits_for_hook"),
    ] {
        if let Some(value) = remove(&mut v1, from) {
            v2.insert(to.into(), value);
        }
    }
    Value::Mapping(v2)
}

/// The dashboard URL of a version 1 `api_url`, with a warning about a `/v1` path.
/// A value that is not an API URL is kept, to fail where `instance` is read.
fn instance_from_api_url(api_url: Value, warnings: &mut Vec<String>) -> Value {
    let Some(text) = api_url.as_str() else {
        return api_url;
    };
    if text.parse::<HttpUrl>().is_ok_and(|url| has_v1_path(&url)) {
        warnings.push(V1_PATH_WARNING.to_owned());
    }
    match text.parse::<ApiUrl>() {
        Ok(url) => Value::String(DashboardUrl::from(url).to_string()),
        Err(_) => api_url,
    }
}

/// A version 1 `matches_ignore` entry may be the hash alone. Version 2 needs a
/// mapping, with an empty name.
fn convert_matches_ignore_entry(entry: Value) -> Value {
    match entry {
        Value::String(hash) => {
            let mut mapping = Mapping::new();
            mapping.insert("name".into(), "".into());
            mapping.insert("match".into(), Value::String(hash));
            Value::Mapping(mapping)
        }
        other => other,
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

    fn read_with_warnings(yaml: &str) -> (ConfigFile, Vec<String>, PathBuf) {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(".gitguardian.yaml");
        write(&path, yaml).expect("write");
        let file = ConfigFile::read(path.clone())
            .and_then(ConfigFile::check_version)
            .expect("config");
        let warnings = file.warnings().to_vec();
        (file, warnings, path)
    }

    /// GIVEN a config file without `version`, with every version 1 key
    /// WHEN it is read
    /// THEN each key is read at its version 2 place, a hash alone in `matches_ignore`
    /// gets an empty name, and the warnings ask to declare the version and migrate,
    /// then name the ignored options.
    #[test]
    fn a_file_without_version_is_converted_from_version_1() {
        let (file, warnings, path) = read_with_warnings(
            "instance: https://gg.example.com\n\
             all_policies: true\n\
             ignore-default-excludes: true\n\
             matches_ignore:\n- abc\n- name: n\n  match: def\n\
             show_secrets: true\n\
             banlisted_detectors: [d]\n\
             paths-ignore: [p]\n\
             exit_zero: true\n\
             verbose: true\n\
             allow_self_signed: true\n\
             max_commits_for_hook: 5\n\
             secret:\n  ignored_paths: [dropped]\n",
        );

        assert_eq!(
            file.text("instance").as_deref(),
            Some("https://gg.example.com")
        );
        let matches: Vec<Mapping> = file.list("secret.ignored_matches").expect("list");
        let names: Vec<(&str, &str)> = matches
            .iter()
            .map(|entry| {
                let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or("?");
                (text("name"), text("match"))
            })
            .collect();
        assert_eq!(names, [("", "abc"), ("n", "def")]);
        assert_eq!(file.flag("secret.show_secrets"), Some(true));
        let detectors: Vec<String> = file.list("secret.ignored_detectors").expect("list");
        assert_eq!(detectors, ["d"]);
        let paths: Vec<String> = file.list("secret.ignored_paths").expect("list");
        assert_eq!(paths, ["p"]);
        assert_eq!(file.flag("exit_zero"), Some(true));
        assert_eq!(file.flag("verbose"), Some(true));
        assert_eq!(file.flag("insecure"), Some(true));
        assert_eq!(file.text("max_commits_for_hook").as_deref(), Some("5"));
        let path = path.display();
        assert_eq!(
            warnings,
            [
                format!(
                    "{path} does not declare a `version` value. Add `version: 2` to your \
                     config to prevent ggshield from falling back to the legacy config format."
                ),
                format!(
                    "{path} uses a deprecated configuration file format. Run `ggshield \
                     --config-path {path} config migrate` to migrate it to the latest version."
                ),
                "The `all_policies` option has been deprecated and is now ignored.".to_owned(),
                "The `ignore_default_exclude` option has been deprecated and is now ignored."
                    .to_owned(),
            ]
        );
    }

    /// GIVEN a version 1 file with `api_url`, alone or next to `instance`
    /// WHEN it is read
    /// THEN `api_url` gives the dashboard URL as instance, with a warning about a `/v1`
    /// path, unless `instance` is there.
    #[parameterized(
        saas = { "api_url: https://api.gitguardian.com\n", "https://dashboard.gitguardian.com", false },
        self_hosted_v1 = {
            "api_url: https://gg.example.com/exposed/v1\n",
            "https://gg.example.com",
            true
        },
        instance_wins = {
            "api_url: https://api.gitguardian.com\ninstance: https://gg.example.com\n",
            "https://gg.example.com",
            false
        },
    )]
    fn a_version_1_api_url_gives_the_instance(yaml: &str, expected: &str, v1_warning: bool) {
        let (file, warnings, _) = read_with_warnings(&format!("version: 1\n{yaml}"));

        assert_eq!(file.text("instance").as_deref(), Some(expected));
        assert_eq!(warnings.contains(&V1_PATH_WARNING.to_owned()), v1_warning);
    }

    /// GIVEN a config file with `version: 3`
    /// WHEN it is read
    /// THEN it is refused.
    #[test]
    fn an_unknown_version_is_refused() {
        let error = read("version: 3\n").expect_err("version 3");

        assert!(matches!(
            error.cause(),
            Cause::Config(ConfigError::UnsupportedVersion(3))
        ));
    }

    /// GIVEN a config file with `allow-self-signed: true` and `insecure: false`
    /// WHEN it is read
    /// THEN `insecure` is set.
    #[test]
    fn allow_self_signed_sets_insecure() {
        let file = read("version: 2\ninsecure: false\nallow-self-signed: true\n").expect("file");

        assert_eq!(file.flag("insecure"), Some(true));
    }

    /// GIVEN a version 2 config file with known keys only, or with unknown keys at the
    /// root and in `secret`
    /// WHEN it is read
    /// THEN each unknown key gets a warning.
    #[parameterized(
        known_keys = {
            "version: 2\ninsecure: true\nsecret:\n  show_secrets: true\n",
            &[],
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
