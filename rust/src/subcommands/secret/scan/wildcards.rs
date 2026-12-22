//! The wildcards of path arguments, which the shells of Windows do not expand.

use std::fs::read_dir;
use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder, escape};

/// Returns the paths that match `argument`, sorted, or `argument` itself if nothing
/// matches. `*` and `?` match within a path component, without regard to case. A `**`
/// component matches any number of directories. A wildcard does not match the dot at
/// the start of the name of a hidden file or directory.
pub fn expand_wildcards(argument: &Path) -> Vec<PathBuf> {
    let mut matches = vec![PathBuf::new()];
    for component in argument.components() {
        let name = component.as_os_str().to_string_lossy();
        matches = if name == "**" {
            matches
                .into_iter()
                .flat_map(with_directories_below)
                .collect()
        } else if let Some(pattern) = wildcard_pattern(&name) {
            let hidden = if name.starts_with('.') {
                HiddenEntries::Included
            } else {
                HiddenEntries::LeftOut
            };
            matches
                .iter()
                .flat_map(|directory| entries(directory, hidden))
                .filter(|path| {
                    path.file_name()
                        .is_some_and(|name| pattern.is_match(&name.to_string_lossy()))
                })
                .collect()
        } else {
            matches
                .iter()
                .map(|directory| directory.join(component))
                .collect()
        };
    }
    matches.retain(|path| path.exists());
    if matches.is_empty() {
        return vec![argument.to_path_buf()];
    }
    matches.sort();
    matches.dedup();
    matches
}

/// Whether the entries whose name starts with a dot are listed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HiddenEntries {
    Included,
    LeftOut,
}

/// Returns the pattern of the names that `component` matches, or `None` if it has no
/// wildcard.
fn wildcard_pattern(component: &str) -> Option<Regex> {
    if !component.contains(['*', '?']) {
        return None;
    }
    let pattern = escape(component).replace(r"\*", ".*").replace(r"\?", ".");
    RegexBuilder::new(&format!("^{pattern}$"))
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .build()
        .ok()
}

/// Returns `directory` and the directories at any depth below it, without the hidden
/// ones and without following symbolic links.
fn with_directories_below(directory: PathBuf) -> Vec<PathBuf> {
    let mut directories = vec![directory];
    let mut index = 0;
    while index < directories.len() {
        let below = entries(&directories[index], HiddenEntries::LeftOut);
        directories.extend(
            below
                .into_iter()
                .filter(|path| path.is_dir() && !path.is_symlink()),
        );
        index += 1;
    }
    directories
}

/// Returns the entries of `directory`, none if it cannot be read.
fn entries(directory: &Path, hidden: HiddenEntries) -> Vec<PathBuf> {
    // An empty path is the current directory.
    let listed = if directory.as_os_str().is_empty() {
        Path::new(".")
    } else {
        directory
    };
    let Ok(entries) = read_dir(listed) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .filter(|name| {
            hidden == HiddenEntries::Included || !name.to_string_lossy().starts_with('.')
        })
        .map(|name| directory.join(name))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs::{create_dir_all, write};

    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;

    /// GIVEN a directory with files, a hidden file and a hidden directory
    /// WHEN an argument is expanded
    /// THEN it gives the visible paths that match, or itself if none does.
    #[parameterized(
        star = { "src/*.env", &["src/A.ENV", "src/b.env"] },
        question_mark = { "src/?.env", &["src/A.ENV", "src/b.env"] },
        directory = { "s*/b.env", &["src/b.env"] },
        any_depth = { "**/*.env", &["src/A.ENV", "src/b.env", "src/deep/er/c.env"] },
        hidden_by_name = { "src/.*nv", &["src/.env"] },
        no_match = { "src/*.txt", &["src/*.txt"] },
        no_wildcard = { "src/b.env", &["src/b.env"] },
    )]
    fn an_argument_gives_the_paths_that_match(argument: &str, expected: &[&str]) {
        let directory = tempdir().expect("tempdir");
        for file in [
            "src/A.ENV",
            "src/b.env",
            "src/.env",
            "src/deep/er/c.env",
            ".venv/d.env",
        ] {
            let path = directory.path().join(file);
            create_dir_all(path.parent().expect("a parent")).expect("create the directory");
            write(path, "a").expect("write");
        }

        let paths = expand_wildcards(&directory.path().join(argument));

        let expected: Vec<PathBuf> = expected
            .iter()
            .map(|path| directory.path().join(path))
            .collect();
        assert_eq!(paths, expected);
    }
}
