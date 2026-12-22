//! The managed settings of Codex: a file of the administrator whose hooks Codex
//! runs for every user, without asking each user to approve them.

use std::cmp::Ordering;
use std::env::var_os;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use gg_fs::find_executable;
use wait_timeout::ChildExt;

/// The first release of Codex that reads the hooks of its managed settings.
const MANAGED_HOOKS_MIN_VERSION: &str = "0.124.0";

/// How long `codex --version` may take.
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// The managed settings file of Codex.
pub(super) fn codex_requirements_path() -> PathBuf {
    if cfg!(windows) {
        let program_data = var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(program_data)
            .join("OpenAI")
            .join("Codex")
            .join("requirements.toml")
    } else {
        PathBuf::from("/etc/codex/requirements.toml")
    }
}

/// Why the Codex of the PATH would ignore its managed hooks, if it would: it is
/// older than the first release that reads them. A version that cannot be read
/// gives no warning.
pub(super) fn codex_managed_hooks_warning() -> Option<String> {
    let version = codex_version()?;
    if compare_versions(&version, MANAGED_HOOKS_MIN_VERSION)? != Ordering::Less {
        return None;
    }
    Some(format!(
        "Codex {version} ignores the hooks in {}: upgrade Codex to \
         {MANAGED_HOOKS_MIN_VERSION} or later",
        codex_requirements_path().display()
    ))
}

/// Why Codex may not run hooks, if its config file `config`, read from `path`,
/// turns them off: `[features] hooks = false`, or the older name
/// `codex_hooks = false`, which Codex reads only when `hooks` is not set.
pub(super) fn codex_hooks_disabled_reason(config: &toml::Table, path: &Path) -> Option<String> {
    let features = config.get("features")?.as_table()?;
    let key = if features.contains_key("hooks") {
        "hooks"
    } else {
        "codex_hooks"
    };
    let enabled = features.get(key)?.as_bool()?;
    if enabled {
        return None;
    }
    Some(format!(
        "Codex may not run hooks: {} sets [features] {key} = false",
        path.display()
    ))
}

/// The version that the Codex of the PATH prints, such as `0.124.0` for
/// `codex-cli 0.124.0`, or `None` when it cannot be read.
fn codex_version() -> Option<String> {
    let codex = find_executable("codex").ok()?;
    let mut child = Command::new(codex)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if child.wait_timeout(VERSION_TIMEOUT).ok().flatten().is_none() {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let mut output = String::new();
    child.stdout.take()?.read_to_string(&mut output).ok()?;
    let version = output.split_whitespace().last()?.to_owned();
    parse_version(&version).map(|_| version)
}

/// A version: its release numbers, and whether a suffix makes it come before or
/// after the release, as for `0.124.0-alpha.1` or `0.124.0.post1`.
#[derive(Debug, PartialEq, Eq)]
struct Version {
    release: Vec<u64>,
    suffix: Ordering,
}

/// Compares the versions `left` and `right`, or `None` when one cannot be read.
fn compare_versions(left: &str, right: &str) -> Option<Ordering> {
    let (left, right) = (parse_version(left)?, parse_version(right)?);
    let length = left.release.len().max(right.release.len());
    let number = |release: &[u64], index| release.get(index).copied().unwrap_or(0);
    let release = (0..length)
        .map(|index| number(&left.release, index).cmp(&number(&right.release, index)))
        .find(|ordering| ordering.is_ne())
        .unwrap_or(Ordering::Equal);
    Some(release.then(left.suffix.cmp(&right.suffix)))
}

/// Parses `text`, a version as PEP 440 reads one closely enough for Codex: an
/// optional `v`, release numbers separated by dots, then an optional pre-release,
/// development or post-release suffix.
fn parse_version(text: &str) -> Option<Version> {
    let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
    let end = text
        .find(|character: char| !character.is_ascii_digit() && character != '.')
        .unwrap_or(text.len());
    let (release, suffix) = text.split_at(end);
    let release = release.strip_suffix('.').unwrap_or(release);
    let release: Vec<u64> = release
        .split('.')
        .map(|number| number.parse().ok())
        .collect::<Option<_>>()?;
    let suffix = suffix
        .trim_start_matches(['-', '_', '.'])
        .to_ascii_lowercase();
    let suffix = if suffix.is_empty() {
        Ordering::Equal
    } else if [
        "a", "b", "c", "rc", "alpha", "beta", "pre", "preview", "dev",
    ]
    .iter()
    .any(|tag| suffix.starts_with(tag))
    {
        Ordering::Less
    } else if ["post", "rev", "r"]
        .iter()
        .any(|tag| suffix.starts_with(tag))
        || suffix.chars().all(|character| character.is_ascii_digit())
    {
        Ordering::Greater
    } else {
        return None;
    };
    Some(Version { release, suffix })
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN two versions
    /// WHEN they are compared
    /// THEN the order is the one of Python's `packaging.version.Version`.
    #[parameterized(
        older = { "0.123.0", "0.124.0", Some(Ordering::Less) },
        same = { "0.124.0", "0.124.0", Some(Ordering::Equal) },
        newer = { "0.130.2", "0.124.0", Some(Ordering::Greater) },
        shorter = { "0.124", "0.124.0", Some(Ordering::Equal) },
        prefixed = { "v1.0.0", "0.124.0", Some(Ordering::Greater) },
        pre_release = { "0.124.0-alpha.1", "0.124.0", Some(Ordering::Less) },
        post_release = { "0.124.0.post1", "0.124.0", Some(Ordering::Greater) },
        not_a_version = { "unknown", "0.124.0", None },
    )]
    fn versions_compare_as_python_compares_them(
        left: &str,
        right: &str,
        expected: Option<Ordering>,
    ) {
        assert_eq!(compare_versions(left, right), expected);
    }

    /// GIVEN the `[features]` of a Codex config file
    /// WHEN it is checked for hooks turned off
    /// THEN `hooks = false` turns them off, `codex_hooks = false` only when
    /// `hooks` is not set, and anything else does not.
    #[parameterized(
        hooks_off = { "[features]\nhooks = false\n", Some("hooks") },
        hooks_on = { "[features]\nhooks = true\n", None },
        old_name_off = { "[features]\ncodex_hooks = false\n", Some("codex_hooks") },
        hooks_wins = { "[features]\nhooks = true\ncodex_hooks = false\n", None },
        not_a_bool = { "[features]\nhooks = \"false\"\n", None },
        no_features = { "model = \"o3\"\n", None },
    )]
    fn hooks_turned_off_by_a_feature(text: &str, key: Option<&str>) {
        let config: toml::Table = toml::from_str(text).expect("TOML");
        let path = Path::new("config.toml");

        let hint = codex_hooks_disabled_reason(&config, path);

        assert_eq!(
            hint,
            key.map(|key| format!(
                "Codex may not run hooks: config.toml sets [features] {key} = false"
            ))
        );
    }
}
