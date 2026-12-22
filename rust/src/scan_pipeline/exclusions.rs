//! The paths that a secret scan leaves out.
//!
//! The patterns follow the rules of `gg_fs::glob`, as in the other GitGuardian
//! clients, so that one configuration excludes the same files in all of them.
use std::path::Path;

use gg_fs::glob::{PatternError, Patterns};
use gg_fs::paths::{canonicalize, project_relative};

use crate::error::{Cause, Error};

/// A pattern that `Exclusions` cannot use.
#[derive(Debug, thiserror::Error)]
#[error("{} is not a valid exclude pattern: {}.", .0.pattern, .0.message)]
struct InvalidPattern(PatternError);

/// The glob-like patterns of `--exclude` and `secret.ignored_paths`, compiled.
///
/// A pattern without a leading `/` matches at any depth. A pattern with a
/// trailing `/` matches a directory. `*` matches within one path component, `**`
/// across components, and a trailing `/**` a directory and everything under it.
#[derive(Debug)]
pub struct Exclusions {
    patterns: Patterns,
}

impl Exclusions {
    /// Returns the exclusions of `patterns`. Fails with a usage error that names
    /// the first invalid pattern.
    pub fn new<'pattern>(patterns: impl IntoIterator<Item = &'pattern str>) -> Result<Self, Error> {
        let patterns = Patterns::new(patterns)
            .map_err(|error| Cause::InvalidSetting(Box::new(InvalidPattern(error))))?;
        Ok(Self { patterns })
    }

    /// Whether `path`, with `/` as separator, matches one of the patterns.
    pub fn is_excluded(&self, path: &str) -> bool {
        self.patterns.matches(path)
    }

    /// Whether the file or directory at `path` matches one of the patterns. It is
    /// tested relative to `root`, a canonical path, with symbolic links resolved. A
    /// path outside `root` is tested as an absolute path, and `root` itself is never
    /// excluded.
    pub fn is_path_excluded(&self, path: &Path, root: &Path) -> bool {
        let resolved = canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if resolved == root {
            return false;
        }
        let tested = project_relative(&resolved, root);
        if resolved.is_dir() {
            self.is_excluded(&format!("{tested}/"))
        } else {
            self.is_excluded(&tested)
        }
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN a pattern
    /// WHEN a path is checked against it
    /// THEN the path is excluded if the pattern matches it.
    #[parameterized(
        name_at_any_depth = { "config.env", "a/b/config.env", true },
        name_is_whole = { "config.env", "a/myconfig.env", false },
        anchored = { "/config.env", "a/config.env", false },
        anchored_at_root = { "/config.env", "config.env", true },
        star_is_one_component = { "src/*.env", "src/a/b.env", false },
        double_star_is_any_depth = { "src/**/*.env", "src/a/b/c.env", true },
        directory = { "vendor/", "a/vendor/lib.py", true },
        default_git = { "**/.git/*/**/*", ".git/hooks/pre-commit", true },
        default_mdx = { "**/*.mdx*", "docs/page.mdx.bak", true },
        star_needs_a_character = { "**/*.mdx*", "docs/page.mdx", false },
        trailing_double_star = { "vendor/**", "vendor/a/b.py", true },
    )]
    fn a_path_is_excluded_if_a_pattern_matches(pattern: &str, path: &str, expected: bool) {
        let exclusions = Exclusions::new([pattern]).expect("valid pattern");

        assert_eq!(exclusions.is_excluded(path), expected);
    }

    /// GIVEN an invalid pattern
    /// WHEN the exclusions are built
    /// THEN the error names the pattern.
    #[parameterized(
        empty = { "" },
        three_stars = { "a/***" },
        stars_before_name = { "**a" },
        stars_after_name = { "a**" },
        empty_component = { "a//b" },
        every_path = { "**/" },
    )]
    fn an_invalid_pattern_is_a_usage_error(pattern: &str) {
        let error = Exclusions::new([pattern]).expect_err("invalid pattern");

        assert!(
            error
                .to_string()
                .contains(&format!("{pattern} is not a valid")),
            "unexpected error: {error}"
        );
    }
}
