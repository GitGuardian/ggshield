//! Parse configuration options in gitguardian YAML config files.
//! This reads both project as well as user-scoped configuration files.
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

    /// Returns the file if it is a version 2 config, with `allow_self_signed` read
    /// as `insecure`. Its deprecation warning is kept in the file's warnings. Fails
    /// for any other version.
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

fn remove(mapping: &mut Mapping, name: &str) -> Option<Value> {
    if let Some(value) = mapping.remove(name) {
        return Some(value);
    }
    let key = mapping
        .keys()
        .find(|candidate| {
            candidate
                .as_str()
                .is_some_and(|candidate| candidate.replace('-', "_") == name)
        })?
        .clone();
    mapping.remove(&key)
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

    fn read(yaml: &str) -> Result<ConfigFile, Error> {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(".gitguardian.yaml");
        write(&path, yaml).expect("write");
        ConfigFile::read(path).and_then(ConfigFile::check_version)
    }

    /// GIVEN a version 2 config file with `allow_self_signed` set to true or false
    /// WHEN it is read
    /// THEN a true value is read as `insecure`, with a deprecation warning that names
    /// the file, and a false value is dropped without a warning.
    #[parameterized(
        enabled = { "allow_self_signed: true", Some(true), true },
        enabled_with_dashes = { "allow-self-signed: true", Some(true), true },
        disabled = { "allow_self_signed: false", None, false },
    )]
    fn allow_self_signed_is_read_as_insecure(line: &str, insecure: Option<bool>, warned: bool) {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(".gitguardian.yaml");
        write(&path, format!("version: 2\n{line}\n")).expect("write");

        let file = ConfigFile::read(path.clone())
            .and_then(ConfigFile::check_version)
            .expect("version 2");

        assert_eq!(file.flag("insecure"), insecure);
        let warning = format!(
            "{}: The 'allow_self_signed' option is deprecated. Use 'insecure: true' instead.",
            path.display()
        );
        let expected = if warned { vec![warning] } else { Vec::new() };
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
