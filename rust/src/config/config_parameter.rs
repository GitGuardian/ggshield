//! Different subcommands of ggshield allow different
//! subsets of sources for configuration settings.
//! For example, certain subcommands do not allow
//! configuration through dotenv files.
//!
//! This module declares a container that holds
//! generic configuration settings from various sources.
//! It captures how the various sources are prioritized by
//! default and allows to inspect settings values from all sources.

use std::fmt;

/// Whether a setting or parameter holds a default value, and of which type.
pub trait DefaultState {
    type Default<T>;
}

/// The state of a setting or parameter without a default value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoDefault;

/// The state of a setting or parameter with a default value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HasDefault;

impl DefaultState for NoDefault {
    type Default<T> = ();
}

impl DefaultState for HasDefault {
    type Default<T> = T;
}

/// Holds the value of a configuration parameter from a configuration source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigParameterValue<T> {
    CommandArg(T),
    DotEnv(T),
    ProcessEnv(T),
    LocalConfig(T),
    GlobalConfig(T),
    /// The record of the machine enrollment.
    Enrollment(T),
}

impl<T> ConfigParameterValue<T> {
    pub fn get(&self) -> &T {
        match self {
            Self::CommandArg(value)
            | Self::DotEnv(value)
            | Self::ProcessEnv(value)
            | Self::LocalConfig(value)
            | Self::GlobalConfig(value)
            | Self::Enrollment(value) => value,
        }
    }

    pub fn map<U>(self, convert: impl FnOnce(T) -> U) -> ConfigParameterValue<U> {
        match self {
            Self::CommandArg(value) => ConfigParameterValue::CommandArg(convert(value)),
            Self::DotEnv(value) => ConfigParameterValue::DotEnv(convert(value)),
            Self::ProcessEnv(value) => ConfigParameterValue::ProcessEnv(convert(value)),
            Self::LocalConfig(value) => ConfigParameterValue::LocalConfig(convert(value)),
            Self::GlobalConfig(value) => ConfigParameterValue::GlobalConfig(convert(value)),
            Self::Enrollment(value) => ConfigParameterValue::Enrollment(convert(value)),
        }
    }

    /// Determines the resolution order of configuration sources
    fn rank(&self) -> u8 {
        match self {
            Self::CommandArg(_) => 0,
            Self::DotEnv(_) => 1,
            Self::ProcessEnv(_) => 2,
            Self::LocalConfig(_) => 3,
            Self::GlobalConfig(_) => 4,
            Self::Enrollment(_) => 5,
        }
    }
}

pub struct ConfigParameter<T, D: DefaultState = NoDefault> {
    values: Vec<ConfigParameterValue<T>>,
    default: D::Default<T>,
}

impl<T, D: DefaultState> ConfigParameter<T, D> {
    pub(super) fn new(default: D::Default<T>) -> Self {
        Self {
            values: Vec::new(),
            default,
        }
    }

    pub fn push(&mut self, value: ConfigParameterValue<T>) {
        self.values.push(value);
        self.values.sort_by_key(ConfigParameterValue::rank);
    }

    pub fn all(&self) -> impl Iterator<Item = &T> {
        self.values.iter().map(ConfigParameterValue::get)
    }

    pub fn values(&self) -> &[ConfigParameterValue<T>] {
        &self.values
    }
}

impl<T> ConfigParameter<T, NoDefault> {
    pub fn value(&self) -> Option<&T> {
        self.values.first().map(ConfigParameterValue::get)
    }
}

impl<T> ConfigParameter<T, HasDefault> {
    pub fn with_default(value: T) -> Self {
        Self::new(value)
    }

    pub fn value(&self) -> &T {
        self.values
            .first()
            .map_or(&self.default, ConfigParameterValue::get)
    }
}

impl<T> Default for ConfigParameter<T, NoDefault> {
    fn default() -> Self {
        Self::new(())
    }
}

impl<T> FromIterator<ConfigParameterValue<T>> for ConfigParameter<T, NoDefault> {
    fn from_iter<I: IntoIterator<Item = ConfigParameterValue<T>>>(values: I) -> Self {
        let mut parameter = Self::default();
        for value in values {
            parameter.push(value);
        }
        parameter
    }
}

impl<T: fmt::Debug, D: DefaultState> fmt::Debug for ConfigParameter<T, D>
where
    D::Default<T>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigParameter")
            .field("values", &self.values)
            .field("default", &self.default)
            .finish()
    }
}

impl<T: Clone, D: DefaultState> Clone for ConfigParameter<T, D>
where
    D::Default<T>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            values: self.values.clone(),
            default: self.default.clone(),
        }
    }
}

impl<T: PartialEq, D: DefaultState> PartialEq for ConfigParameter<T, D>
where
    D::Default<T>: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.values == other.values && self.default == other.default
    }
}

impl<T: Eq, D: DefaultState> Eq for ConfigParameter<T, D> where D::Default<T>: Eq {}

#[cfg(test)]
mod tests {
    use super::ConfigParameterValue::{CommandArg, DotEnv, GlobalConfig, LocalConfig, ProcessEnv};
    use super::*;

    /// GIVEN a parameter without a value from any source
    /// WHEN it is resolved
    /// THEN there is no value.
    #[test]
    fn a_parameter_without_values_resolves_to_none() {
        let parameter = ConfigParameter::<bool>::default();

        assert_eq!(parameter.value(), None);
        assert_eq!(parameter.all().count(), 0);
    }

    /// GIVEN one value from every source, given from the lowest to the highest
    /// WHEN the values are listed
    /// THEN they are in the order command argument, `.env`, process environment,
    /// local config, global config.
    #[test]
    fn values_are_ordered_by_the_precedence_of_their_source() {
        let parameter: ConfigParameter<&str> = [
            GlobalConfig("global"),
            LocalConfig("local"),
            DotEnv("dotenv"),
            ProcessEnv("process"),
            CommandArg("argument"),
        ]
        .into_iter()
        .collect();

        assert_eq!(
            parameter.values(),
            [
                CommandArg("argument"),
                DotEnv("dotenv"),
                ProcessEnv("process"),
                LocalConfig("local"),
                GlobalConfig("global"),
            ]
        );
        assert_eq!(parameter.value(), Some(&"argument"));
    }

    /// GIVEN a parameter with a default
    /// WHEN no source sets a value, and then the global config sets one
    /// THEN the default is resolved first, and the global config value after.
    #[test]
    fn the_default_is_resolved_until_a_source_sets_a_value() {
        let mut parameter = ConfigParameter::with_default(60);
        assert_eq!(parameter.value(), &60);

        parameter.push(GlobalConfig(90));

        assert_eq!(parameter.value(), &90);
    }

    /// GIVEN a value from the process environment
    /// WHEN a `.env` value and then a global config value are pushed
    /// THEN the `.env` value is the resolved one.
    #[test]
    fn a_pushed_value_takes_its_place_by_precedence() {
        let mut parameter = ConfigParameter::default();
        parameter.push(ProcessEnv(30));
        assert_eq!(parameter.value(), Some(&30));

        parameter.push(DotEnv(60));
        parameter.push(GlobalConfig(90));

        assert_eq!(parameter.value(), Some(&60));
        assert_eq!(
            parameter.values(),
            [DotEnv(60), ProcessEnv(30), GlobalConfig(90)]
        );
    }

    /// GIVEN a set-like parameter with values from a command argument and both
    /// config files
    /// WHEN all values are read
    /// THEN every source contributes, highest precedence first.
    #[test]
    fn all_yields_the_values_of_every_source() {
        let parameter: ConfigParameter<Vec<&str>> = [
            GlobalConfig(vec!["vendor/**"]),
            CommandArg(vec!["*.lock", "dist/**"]),
            LocalConfig(vec!["tests/**"]),
        ]
        .into_iter()
        .collect();

        let merged: Vec<&str> = parameter.all().flatten().copied().collect();

        assert_eq!(merged, ["*.lock", "dist/**", "tests/**", "vendor/**"]);
    }

    /// GIVEN two values from the same source
    /// WHEN the parameter is resolved
    /// THEN the one given first wins.
    #[test]
    fn the_first_of_two_values_from_one_source_wins() {
        let mut parameter = ConfigParameter::default();
        parameter.push(ProcessEnv("first"));
        parameter.push(ProcessEnv("second"));

        assert_eq!(parameter.value(), Some(&"first"));
    }
}
