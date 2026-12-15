//! Booleans read from the usual words for yes and no.
use std::str::FromStr;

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
