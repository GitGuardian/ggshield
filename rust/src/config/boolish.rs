//! Booleans read from the usual words for yes and no.
use std::str::FromStr;

use serde::Deserialize as _;

/// A boolean read from text. `1`, `true`, `t`, `yes`, `y` and `on` are true. An
/// empty text, `0`, `false`, `f`, `no`, `n` and `off` are false. Case and
/// surrounding spaces are ignored.
#[derive(Debug, Clone, Copy)]
pub struct Boolish(pub bool);

impl FromStr for Boolish {
    type Err = InvalidBoolish;

    fn from_str(text: &str) -> Result<Self, InvalidBoolish> {
        match text.trim().to_lowercase().as_str() {
            "1" | "true" | "t" | "yes" | "y" | "on" => Ok(Self(true)),
            "" | "0" | "false" | "f" | "no" | "n" | "off" => Ok(Self(false)),
            _ => Err(InvalidBoolish(text.to_owned())),
        }
    }
}

/// A text that is not one of the words of `Boolish`.
#[derive(Debug, thiserror::Error)]
#[error(
    "'{0}' is not a valid boolean. Recognized values: , 0, 1, f, false, n, no, off, on, t, true, y, yes"
)]
pub struct InvalidBoolish(String);

/// A boolean written in a YAML config file. The Python version reads the file
/// with PyYAML, which follows YAML 1.1 and reads `y`, `yes`, `n`, `no`, `on`
/// and `off` as booleans. `serde_yaml_ng` follows YAML 1.2, where only `true`
/// and `false` are booleans and the other words are text, so they are read
/// here. Case is ignored, as in YAML 1.1. Anything else is not a boolean.
pub fn yaml_bool(text: &str) -> Option<bool> {
    match text.to_lowercase().as_str() {
        "y" | "yes" | "true" | "on" => Some(true),
        "n" | "no" | "false" | "off" => Some(false),
        _ => None,
    }
}

/// Deserializes an optional boolean from a YAML config file, accepting the
/// YAML 1.1 words of `yaml_bool` as well as `true` and `false`. A missing or
/// `null` value is `None`, as an unset key is.
pub fn deserialize_yaml_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum YamlBool {
        Bool(bool),
        Text(String),
    }

    match Option::<YamlBool>::deserialize(deserializer)? {
        None => Ok(None),
        Some(YamlBool::Bool(flag)) => Ok(Some(flag)),
        Some(YamlBool::Text(text)) => yaml_bool(&text).map(Some).ok_or_else(|| {
            serde::de::Error::invalid_value(serde::de::Unexpected::Str(&text), &"a boolean")
        }),
    }
}
