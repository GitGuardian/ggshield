//! `secret.ignored_paths`: which files a scan never reads.
//!
//! Port of `core/filter.py`'s `translate_user_pattern()` /
//! `init_exclusion_regexes()` and `utils/files.py`'s `is_path_excluded()`.
//! `add_secret_scan_common_options()` unions the user's globs with
//! `IGNORED_DEFAULT_WILDCARDS` for every `secret scan` command, so the hook
//! does too.

use std::path::PathBuf;

use regex::{Regex, RegexSet};

use crate::subcommands::secret::scan::ai_hook::user_config::SecretConfig;

/// `IGNORED_DEFAULT_WILDCARDS`, in `cmd/secret/scan/secret_scan_common_options.py`.
const IGNORED_DEFAULT_WILDCARDS: [&str; 13] = [
    "**/.git/*/**/*",
    "**/.pytest_cache/**/*",
    "**/.mypy_cache/**/*",
    "**/.venv/**/*",
    "**/.eggs/**/*",
    "**/.eggs-info/**/*",
    "**/vendor/**/*",
    "**/vendors/**/*",
    "**/node_modules/**/*",
    "top-1000.txt*",
    "**/*.storyboard*",
    "**/*.xib",
    "**/*.mdx*",
];

/// `REGEX_SPECIAL_CHARS`. `*` is escaped here and unescaped by the two
/// substitutions below, as Python does it.
const REGEX_SPECIAL_CHARS: &str = ".^$+*?{}()[]\\|";

/// The compiled `secret.ignored_paths`, ready to test paths against.
#[derive(Debug, Default)]
pub struct Exclusions {
    /// The user's own globs, tested project-relative, see `is_excluded`.
    user: RegexSet,
    /// `IGNORED_DEFAULT_WILDCARDS`, tested project-relative, see `is_excluded`.
    default: RegexSet,
}

impl Exclusions {
    /// Compile the user's globs and the default wildcards.
    ///
    /// Diverges from Python on an invalid pattern: Python raises `UsageError`,
    /// which here would fail every event closed over a typo. Dropping the glob
    /// scans more, not less.
    pub fn new(secret_config: &SecretConfig) -> Self {
        Exclusions {
            user: compile(secret_config.ignored_paths.iter().map(String::as_str)),
            default: compile(IGNORED_DEFAULT_WILDCARDS.into_iter()),
        }
    }

    /// `is_path_excluded()` for the file a Read names, in a project rooted at
    /// `cwd`.
    ///
    /// Both groups are tested against the path *relative to the project*, and
    /// with symlinks resolved, as Python's hook does. The globs are written
    /// about paths inside a checkout, so against an absolute path they also
    /// match on an ancestor outside it — `tmp/**` would exclude every read in a
    /// checkout under `/tmp/`, a checkout under `~/vendor/` would have every
    /// read excluded by the default wildcards — and on the name of a link parked
    /// in `node_modules/` that points anywhere at all.
    ///
    /// With no cwd there is no project: the user's globs are then tested against
    /// the identifier as given, as Python does, and the default wildcards
    /// against the resolved path, where Python tests the identifier as given.
    ///
    /// Python's directory branch (a trailing `/`, so a directory pattern can
    /// match) is not reproduced: the hook only asks about files a tool named.
    #[must_use]
    pub fn is_excluded(&self, path: &str, cwd: &str) -> bool {
        let relative = project_relative(path, cwd);
        let user = if cwd.is_empty() {
            posix(path)
        } else {
            relative.clone()
        };
        self.user.is_match(&user) || self.default.is_match(&relative)
    }
}

/// One set per group: the whole group compiles into a single automaton, and
/// every hook run pays that compilation.
fn compile<'a>(patterns: impl Iterator<Item = &'a str>) -> RegexSet {
    let translated: Vec<String> = patterns
        .filter(|pattern| is_pattern_valid(pattern))
        .map(translate_user_pattern)
        .collect();
    RegexSet::new(&translated).unwrap_or_else(|_| {
        // A glob `regex` rejects drops itself rather than the whole set.
        RegexSet::new(
            translated
                .iter()
                .filter(|pattern| Regex::new(pattern).is_ok()),
        )
        .unwrap_or_else(|_| RegexSet::empty())
    })
}

/// `path` with the separators the patterns are written with. Only Windows has
/// `\` as a separator; on POSIX it is an ordinary filename character, which is
/// why `PurePosixPath` leaves it alone there.
#[cfg(windows)]
fn posix(path: &str) -> String {
    path.replace('\\', "/")
}

#[cfg(not(windows))]
fn posix(path: &str) -> String {
    path.to_string()
}

/// `path` relative to `cwd`, symlinks resolved. Falls back to `path` itself when
/// there is no cwd, when the file is gone, or when it resolves outside the
/// project — there is no project-relative form then.
fn project_relative(path: &str, cwd: &str) -> String {
    let real = |raw: &str| std::fs::canonicalize(raw).unwrap_or_else(|_| PathBuf::from(raw));
    let resolved = real(path);
    let relative = if cwd.is_empty() {
        resolved.as_path()
    } else {
        // Component-wise, so a sibling directory sharing a name prefix with the
        // project is not mistaken for being inside it.
        resolved
            .strip_prefix(real(cwd))
            .unwrap_or(resolved.as_path())
    };
    posix(&relative.to_string_lossy())
}

/// `is_pattern_valid()`: `***` is never valid, and a `**` must be a whole path
/// segment.
fn is_pattern_valid(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.contains("***") {
        return false;
    }
    let bytes = pattern.as_bytes();
    for (index, window) in bytes.windows(2).enumerate() {
        if window != b"**" {
            continue;
        }
        // A "**" must be immediately followed by a "/" ...
        if bytes.get(index + 2).is_some_and(|byte| *byte != b'/') {
            return false;
        }
        // ... and be at the start, or immediately preceded by a "/".
        if index > 0 && bytes[index - 1] != b'/' {
            return false;
        }
    }
    true
}

/// `translate_user_pattern()`: a glob to the same pattern string Python builds
/// for it. `regex` and `re` are different flavors, so the translation stays
/// within the constructs both read alike.
fn translate_user_pattern(pattern: &str) -> String {
    let mut escaped = String::with_capacity(pattern.len() * 2);
    for character in pattern.chars() {
        if REGEX_SPECIAL_CHARS.contains(character) {
            escaped.push('\\');
        }
        escaped.push(character);
    }

    // Anchor the end unless the pattern names a directory, and the start only
    // when the pattern is absolute; otherwise it may begin at any segment.
    if !escaped.ends_with('/') {
        escaped.push('$');
    }
    let mut translated = if let Some(rest) = escaped.strip_prefix('/') {
        format!("^{rest}")
    } else {
        format!("(^|/){escaped}")
    };

    // A trailing "**" matches everything inside the directory, as in .gitignore.
    if let Some(prefix) = translated.strip_suffix("\\*\\*$") {
        translated = format!("{prefix}.*$");
    }

    // Order matters: "**/" first, so the "*" rule cannot eat half of one.
    translated = translated.replace("\\*\\*/", "([^/]+/)*");
    translated.replace("\\*", "([^/]+)")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exclusions(patterns: &[&str]) -> Exclusions {
        Exclusions::new(&SecretConfig {
            ignored_paths: patterns.iter().map(|p| (*p).to_string()).collect(),
            ..SecretConfig::default()
        })
    }

    /// GIVEN the globs Python's own tests translate
    /// WHEN they are translated here
    /// THEN the regex is `translate_user_pattern()`'s, character for character.
    #[test]
    fn the_translation_is_the_python_one() {
        for (pattern, expected) in [
            ("tests/fixtures/**", "(^|/)tests/fixtures/.*$"),
            ("**/tmp/**", "(^|/)([^/]+/)*tmp/.*$"),
            ("**", "(^|/).*$"),
            ("/rooted/path", "^rooted/path$"),
            ("a directory/", "(^|/)a directory/"),
            ("**/*.sops", "(^|/)([^/]+/)*([^/]+)\\.sops$"),
            ("top-1000.txt*", "(^|/)top-1000\\.txt([^/]+)$"),
        ] {
            assert_eq!(translate_user_pattern(pattern), expected, "{pattern}");
        }
    }

    /// GIVEN patterns Python's `is_pattern_valid()` rejects
    /// WHEN they are validated
    /// THEN they are rejected here too.
    #[test]
    fn invalid_patterns_are_rejected() {
        for bad in ["", "a***b", "a**/b", "**a/b", "x/**y"] {
            assert!(!is_pattern_valid(bad), "{bad} should be invalid");
        }
        for good in ["**/a", "a/**/b", "a/**", "*.py", "/rooted"] {
            assert!(is_pattern_valid(good), "{good} should be valid");
        }
    }

    /// GIVEN a glob written relative to the repo
    /// WHEN an absolute path is tested, as the hook always gets from an agent
    /// THEN it still matches: the translation anchors on `(^|/)`.
    #[test]
    fn a_relative_glob_matches_an_absolute_path() {
        let excluded = exclusions(&["tests/fixtures/**"]);
        assert!(excluded.is_excluded("tests/fixtures/creds.py", ""));
        assert!(excluded.is_excluded("/home/me/repo/tests/fixtures/creds.py", ""));
        assert!(!excluded.is_excluded("/home/me/repo/src/creds.py", ""));
    }

    /// GIVEN a trailing `**`
    /// WHEN a nested path is tested
    /// THEN it matches: a trailing `**` matches everything inside the
    /// directory, at any depth, as in Python and in .gitignore.
    #[test]
    fn a_trailing_double_star_matches_at_any_depth() {
        let excluded = exclusions(&["tests/fixtures/**"]);
        assert!(excluded.is_excluded("tests/fixtures/a", ""));
        assert!(excluded.is_excluded("tests/fixtures/creds.py", ""));
        assert!(excluded.is_excluded("tests/fixtures/sub/creds.py", ""));
        assert!(excluded.is_excluded("/abs/tests/fixtures/sub/creds.py", ""));
        assert!(!excluded.is_excluded("tests/fixturesdir/creds.py", ""));
    }

    /// GIVEN a Windows path
    /// WHEN it is tested against a glob written with forward slashes
    /// THEN it matches, because `\` is a separator there and is normalized first.
    #[cfg(windows)]
    #[test]
    fn a_windows_path_matches_a_posix_glob() {
        assert!(
            exclusions(&["tests/fixtures/**"])
                .is_excluded(r"C:\Users\me\repo\tests\fixtures\creds.py", "")
        );
    }

    /// GIVEN a POSIX filename containing backslashes
    /// WHEN it is tested against the default wildcards
    /// THEN they do not match: there `\` is an ordinary filename character, and
    /// `PurePosixPath` leaves it alone, so Python scans this file too.
    #[cfg(not(windows))]
    #[test]
    fn backslashes_are_ordinary_characters_on_posix() {
        let excluded = exclusions(&[]);
        assert!(!excluded.is_excluded(r"/repo/node_modules\pkg\x.py", "/repo"));
        assert!(!excluded.is_excluded(r"node_modules\pkg\x.py", ""));
        assert!(excluded.is_excluded("/repo/node_modules/pkg/x.py", "/repo"));
    }

    /// GIVEN no user config at all
    /// WHEN a vendored path inside the project is tested
    /// THEN the default wildcards still exclude it.
    #[test]
    fn the_default_wildcards_apply_without_any_user_config() {
        let excluded = exclusions(&[]);
        assert!(excluded.is_excluded("/repo/node_modules/pkg/creds.py", "/repo"));
        assert!(excluded.is_excluded("/repo/.venv/lib/thing.py", "/repo"));
        assert!(!excluded.is_excluded("/repo/src/creds.py", "/repo"));
    }

    /// GIVEN a project whose own path runs through a vendor-like directory
    /// WHEN a file inside it is tested
    /// THEN the default wildcards do not match: they are tested relative to the
    /// project, so an ancestor outside it cannot exclude the whole checkout.
    #[test]
    fn the_default_wildcards_ignore_ancestors_above_the_project() {
        let excluded = exclusions(&[]);
        for root in [
            "/home/me/vendor/proj",
            "/home/me/node_modules/proj",
            "/home/me/.venv/proj",
        ] {
            assert!(
                !excluded.is_excluded(&format!("{root}/src/creds.env"), root),
                "{root}"
            );
            // ...and a vendored tree *inside* the project still is.
            assert!(
                excluded.is_excluded(&format!("{root}/vendor/lib/creds.env"), root),
                "{root}"
            );
        }
    }

    /// GIVEN a sibling directory whose name starts with the project's own name
    /// WHEN a file inside it is tested
    /// THEN nothing is stripped: `strip_prefix` compares whole components, so the
    /// sibling is not taken for being inside the project.
    #[test]
    fn a_sibling_sharing_a_name_prefix_is_not_inside_the_project() {
        let excluded = exclusions(&[]);
        // Stripping "/home/me/proj" as a string would leave "top-1000.txt.bak",
        // which `top-1000.txt*` matches.
        assert!(!excluded.is_excluded("/home/me/projtop-1000.txt.bak", "/home/me/proj"));
        assert!(excluded.is_excluded("/home/me/proj/top-1000.txt.bak", "/home/me/proj"));
    }

    /// GIVEN a user glob naming a directory the project itself sits under
    /// WHEN a file inside the project is tested
    /// THEN it is not excluded: the user's globs are tested relative to the
    /// project too, so an ancestor outside it cannot exclude the whole checkout.
    #[test]
    fn a_user_glob_ignores_ancestors_above_the_project() {
        for glob in ["**/vendor/**/*", "vendor/**"] {
            let excluded = exclusions(&[glob]);
            assert!(
                !excluded.is_excluded("/home/me/vendor/proj/src/creds.env", "/home/me/vendor/proj"),
                "{glob}"
            );
            // ...and a matching tree *inside* the project still is.
            assert!(
                excluded.is_excluded(
                    "/home/me/vendor/proj/vendor/lib/creds.env",
                    "/home/me/vendor/proj"
                ),
                "{glob}"
            );
        }
    }

    /// GIVEN a symlink parked in `node_modules` pointing outside it
    /// WHEN the link is read
    /// THEN it is not excluded: the default wildcards are tested against where
    /// the bytes live, so a link cannot hide a file behind an excluded name.
    ///
    /// Unix only: creating a symlink on Windows needs a privilege a test runner
    /// is not guaranteed to have.
    #[cfg(unix)]
    #[test]
    fn a_symlink_out_of_a_vendored_tree_is_not_excluded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("node_modules/.cache")).expect("mkdir");
        let outside = root.join("credentials");
        std::fs::write(&outside, "TOKEN=abc").expect("write");
        let link = root.join("node_modules/.cache/x");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink");

        let excluded = exclusions(&[]);
        let cwd = root.to_string_lossy();
        assert!(!excluded.is_excluded(&link.to_string_lossy(), &cwd));

        // A real file in the same tree stays excluded.
        let real = root.join("node_modules/pkg/creds.env");
        std::fs::create_dir_all(real.parent().expect("parent")).expect("mkdir");
        std::fs::write(&real, "TOKEN=abc").expect("write");
        assert!(excluded.is_excluded(&real.to_string_lossy(), &cwd));
    }

    /// GIVEN one unparseable glob among good ones
    /// WHEN the set is compiled
    /// THEN the bad one is dropped and the rest still exclude.
    #[test]
    fn a_bad_glob_is_dropped_rather_than_fatal() {
        let excluded = exclusions(&["a***b", "tests/fixtures/**"]);
        assert!(excluded.is_excluded("/repo/tests/fixtures/creds.py", ""));
        assert!(!excluded.is_excluded("/repo/a-b", ""));
    }

    /// GIVEN a glob whose translation is past what `regex` will compile
    /// WHEN the set is compiled
    /// THEN only that glob is dropped, and the others still exclude.
    #[test]
    fn an_oversized_glob_does_not_take_the_rest_of_the_set_with_it() {
        let oversized = "**/".repeat(10_000);
        assert!(is_pattern_valid(&oversized));
        assert!(RegexSet::new([translate_user_pattern(&oversized)]).is_err());

        let excluded = exclusions(&[&oversized, "tests/fixtures/**"]);
        assert!(excluded.is_excluded("/repo/tests/fixtures/creds.py", ""));
    }
}
