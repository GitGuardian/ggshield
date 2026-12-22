//! `ggshield secret ignore`: adds secrets to the ignored matches of a config file.

use std::collections::BTreeSet;

use clap::{ArgAction, ArgMatches, Args};
use serde_yaml_ng::{Mapping, Value, to_value};

use crate::cli::usage_error;
use crate::config::{Logging, Sources, resolve_insecure};
use crate::error::{Cause, Error};
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::output::{Output, pluralize, styled_path};
use crate::scan_pipeline::{
    IgnoredMatch, IgnoredMatchEntry, LastFoundSecrets, add_earlier_file_to_gitignore,
};
use crate::subcommands::start;
use crate::ui::Ui;

/// The subcommand path of `ggshield secret ignore`, for its usage errors.
const IGNORE_PATH: &[&str] = &["secret", "ignore"];

/// The config key that lists the ignored secrets.
const IGNORED_MATCHES_KEY: &str = "secret.ignored_matches";

/// The arguments of `ggshield secret ignore`.
#[derive(Debug, Args)]
pub struct IgnoreArgs {
    /// The SHA of the secret to ignore, as a scan shows it.
    #[arg(value_name = "SECRET_SHA")]
    secret_sha: Option<String>,
    /// Name of the secret to ignore.
    #[arg(long, value_name = "NAME", allow_hyphen_values = true)]
    name: Option<String>,
    /// Ignore secrets found in the last `ggshield secret scan` run.
    #[arg(long)]
    last_found: bool,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Runs `ggshield secret ignore` and returns its exit code.
pub fn run(args: IgnoreArgs, matches: ArgMatches) -> Result<ExitCode, Failure> {
    ExitCodePolicy::default().apply(ignore(args, matches))
}

/// Adds the secrets that `args` select to the config file, and prints their number.
fn ignore(args: IgnoreArgs, matches: ArgMatches) -> Result<ExitCode, Error> {
    let sources = Sources::load(matches)?;
    let mut warnings = sources.warnings();
    warnings.extend(resolve_insecure(&sources).warning);
    let ui = start(&Logging::load(&sources)?, warnings)?;
    add_earlier_file_to_gitignore();

    let secrets = secrets_to_ignore(args, &ui)?;
    let count = secrets.len();
    let mut file = sources.config_file_to_write()?;
    let entries = file.list(IGNORED_MATCHES_KEY)?;
    for key in unknown_entry_keys(&entries) {
        ui.warning(format_args!(
            "{}: Unrecognized key in config: {IGNORED_MATCHES_KEY}.{key}",
            file.path().display()
        ));
    }
    let entries = add_ignored_matches(entries, secrets);
    if !entries.is_empty() {
        let entries = to_value(entries).map_err(|_| Cause::Internal)?;
        file.set(IGNORED_MATCHES_KEY, entries);
    }
    // The file is saved even if no secret is added.
    file.save()?;
    Output::new(None).text(&format!(
        "Added {count} {} to the {IGNORED_MATCHES_KEY} section of {}.",
        pluralize(count, "secret", "secrets"),
        styled_path(file.path())
    ))?;
    Ok(ExitCode::Success)
}

/// Returns the secrets that `args` select, or a usage error.
fn secrets_to_ignore(args: IgnoreArgs, ui: &Ui) -> Result<Vec<IgnoredMatch>, Error> {
    // An empty argument counts as not given.
    let secret_sha = args.secret_sha.filter(|sha| !sha.is_empty());
    let name = args.name.filter(|name| !name.is_empty());
    let problem = match (args.last_found, secret_sha, name) {
        (true, None, None) => return last_found_secrets(ui),
        (false, Some(sha), Some(name)) => {
            return Ok(vec![IgnoredMatch {
                name: Some(name),
                value: sha,
            }]);
        }
        (true, _, _) => "Option `--last-found` cannot be used with `SECRET_SHA` or `--name`.",
        (false, None, _) => "Argument `SECRET_SHA` is required, unless `--last-found` is used.",
        (false, Some(_), None) => "Option `--name` is required when ignoring a secret.",
    };
    Err(usage_error(IGNORE_PATH, problem))
}

/// Returns the secrets of `.cache_ggshield`, and warns about its unknown keys.
fn last_found_secrets(ui: &Ui) -> Result<Vec<IgnoredMatch>, Error> {
    let LastFoundSecrets {
        secrets,
        unknown_keys,
    } = LastFoundSecrets::read()?;
    let keys = unknown_keys
        .keys()
        .filter_map(Value::as_str)
        .chain(unknown_entry_keys(&secrets));
    for key in keys {
        ui.warning(format_args!("Unrecognized key in cache: {key}"));
    }
    Ok(secrets
        .into_iter()
        .map(|entry| entry.ignored_match)
        .collect())
}

/// Returns the keys of `entries` that ggshield does not know, each once.
fn unknown_entry_keys(entries: &[IgnoredMatchEntry]) -> BTreeSet<&str> {
    entries
        .iter()
        .flat_map(|entry| entry.unknown_keys.keys())
        .filter_map(Value::as_str)
        .collect()
}

/// Returns `entries` with each of `secrets` listed once, and a name in each entry.
fn add_ignored_matches(
    mut entries: Vec<IgnoredMatchEntry>,
    secrets: Vec<IgnoredMatch>,
) -> Vec<IgnoredMatchEntry> {
    for secret in secrets {
        let listed = entries
            .iter_mut()
            .map(|entry| &mut entry.ignored_match)
            .find(|listed| listed.value == secret.value);
        match listed {
            None => entries.push(IgnoredMatchEntry {
                ignored_match: secret,
                unknown_keys: Mapping::new(),
            }),
            Some(listed) if listed.name.as_deref().is_none_or(str::is_empty) => {
                listed.name = secret.name;
            }
            Some(_) => {}
        }
    }
    // An entry without a name is written with an empty one.
    for entry in &mut entries {
        entry.ignored_match.name.get_or_insert_default();
    }
    entries
}

#[cfg(test)]
mod tests {
    use serde_yaml_ng::from_str;
    use yare::parameterized;

    use super::*;

    /// GIVEN the entries of a config file and a secret to ignore
    /// WHEN the secret is added
    /// THEN an entry with the same match is completed and not repeated, and the other
    /// entries keep their unknown keys and get a name.
    #[parameterized(
        new = {
            "- {match: other, reason: test}",
            "[{name: '', match: other, reason: test}, {name: new, match: sha}]"
        },
        listed_with_a_name = {
            "- {name: kept, match: sha}",
            "[{name: kept, match: sha}]"
        },
        listed_without_a_name = {
            "- {match: sha, reason: test}",
            "[{name: new, match: sha, reason: test}]"
        },
    )]
    fn a_secret_is_listed_once(entries: &str, expected: &str) {
        let secret = IgnoredMatch {
            name: Some("new".to_owned()),
            value: "sha".to_owned(),
        };

        let entries = add_ignored_matches(from_str(entries).expect("entries"), vec![secret]);

        assert_eq!(
            to_value(entries).expect("value"),
            from_str::<Value>(expected).expect("expected")
        );
    }
}
