//! The author, date and files of a commit, from the raw header that git prints.

use std::str::FromStr;
use std::sync::LazyLock;

use regex::Regex;

use crate::git::PatchParseError;

/// The start of each file line of a raw header.
static FILE_LINE_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("[\n\0]:").expect("valid file line pattern"));

/// The author and date lines of a commit header.
static AUTHOR_AND_DATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Author:\s(?P<name>.*?) <(?P<email>.*?)>\nDate:\s+(?P<date>.+)")
        .expect("valid author pattern")
});

/// What a commit did to a file, from the status letters of the raw header. For a
/// merge, a modification by any parent wins over the other statuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMode {
    /// Added, copied, or changed in type.
    New,
    /// Modified. For a merge, modified by at least one parent.
    Modify,
    /// Deleted.
    Delete,
    /// Renamed. `PatchFileInfo::old_path` holds the path before the commit.
    Rename,
    /// Unmerged, because of a conflict.
    Unmerged,
}

/// A file that a commit changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchFileInfo {
    /// The path after the commit, relative to the root of the working tree.
    pub path: String,
    /// The path before the commit, for a renamed or copied file.
    pub old_path: Option<String>,
    /// What the commit did to the file.
    pub mode: FileMode,
}

/// Who made a commit, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Author {
    /// The name of the author, as git prints it.
    pub name: String,
    /// The email address of the author, without the angle brackets.
    pub email: String,
    /// The date as git prints it.
    pub date: String,
}

/// The author, date and files of a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitInformation {
    /// The author of the commit, with the date of the commit.
    pub author: Author,
    /// The files that the commit changed. Empty for an empty commit.
    pub files: Vec<PatchFileInfo>,
}

/// Parses the output of `git show --raw -z <commit>`: the `Author:` and `Date:`
/// lines, then one raw line per changed file.
pub fn parse_commit_information(output: &str) -> Result<CommitInformation, PatchParseError> {
    let RawHeader { info, file_lines } = split_raw_header(output);
    let captures = AUTHOR_AND_DATE.captures(info).ok_or_else(|| {
        PatchParseError::new(format!("Failed to extract commit info from `{info}`"))
    })?;
    let author = Author {
        name: captures["name"].to_string(),
        email: captures["email"].to_string(),
        date: captures["date"].to_string(),
    };
    let files = file_lines
        .into_iter()
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    Ok(CommitInformation { author, files })
}

/// The parts of a raw header.
pub(super) struct RawHeader<'header> {
    /// The text before the first file line, such as the author and message of a
    /// commit. Empty if the header starts with a file line.
    pub(super) info: &'header str,
    /// The file lines, without their leading `:`.
    pub(super) file_lines: Vec<&'header str>,
}

/// Splits a raw header into the text before its first file line and its file
/// lines.
pub(super) fn split_raw_header(header: &str) -> RawHeader<'_> {
    match header.strip_prefix(':') {
        Some(file_lines) => RawHeader {
            info: "",
            file_lines: FILE_LINE_START.split(file_lines).collect(),
        },
        None => {
            let mut parts = FILE_LINE_START.split(header);
            RawHeader {
                info: parts.next().unwrap_or_default(),
                file_lines: parts.collect(),
            }
        }
    }
}

impl FromStr for PatchFileInfo {
    type Err = PatchParseError;

    /// Parses a file line of a raw header, without its leading `:`: the modes, the
    /// SHAs and the status letters, then the path, then the new path for a rename
    /// or a copy. A merge has one status letter per parent. The status must hold
    /// one of the letters M, U, C, A, T, R and D.
    fn from_str(line: &str) -> Result<Self, Self::Err> {
        let mut fields = line.trim_end_matches('\0').split('\0');
        let prefix = fields.next().unwrap_or_default();
        let Some(first_path) = fields.next() else {
            return Err(PatchParseError::new(
                "not enough values to unpack (expected at least 2, got 1)".to_string(),
            ));
        };
        let (old_path, path) = match fields.next() {
            Some(new_path) => (Some(normalize_path(first_path)), new_path),
            None => (None, first_path),
        };
        let status = prefix
            .rsplit(' ')
            .next()
            .unwrap_or_default()
            .trim_end_matches(|character: char| character.is_ascii_digit());
        let mode = if status.contains('M') {
            FileMode::Modify
        } else if status.contains('U') {
            FileMode::Unmerged
        } else if status.contains(['C', 'A', 'T']) {
            FileMode::New
        } else if status.contains('R') {
            FileMode::Rename
        } else if status.contains('D') {
            FileMode::Delete
        } else {
            return Err(PatchParseError::new(format!(
                "Can't parse header line {line}: unknown status {status}"
            )));
        };
        Ok(Self {
            path: normalize_path(path),
            old_path,
            mode,
        })
    }
}

/// Returns `path` without empty and `.` components.
pub(super) fn normalize_path(path: &str) -> String {
    let components: Vec<&str> = path
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();
    let joined = components.join("/");
    match (path.starts_with('/'), joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".to_string(),
        (false, false) => joined,
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN the header of a commit that adds a file and renames another
    /// WHEN it is parsed
    /// THEN it has the author, the date and both files with their modes.
    #[test]
    fn a_commit_header_has_its_author_and_files() {
        let output = "commit 059f\nAuthor: Contract Test <test@example.com>\n\
            Date:   Thu Jan 1 00:00:00 2026 +0000\n\n    add config\n\n\
            :000000 100644 0000000 1234567 A\0config.env\0\
            :100644 100644 1234567 1234567 R100\0old.txt\0new.txt\0";

        let information = parse_commit_information(output).expect("valid header");

        assert_eq!(
            information.author,
            Author {
                name: "Contract Test".to_string(),
                email: "test@example.com".to_string(),
                date: "Thu Jan 1 00:00:00 2026 +0000".to_string(),
            }
        );
        assert_eq!(
            information.files,
            [
                PatchFileInfo {
                    path: "config.env".to_string(),
                    old_path: None,
                    mode: FileMode::New,
                },
                PatchFileInfo {
                    path: "new.txt".to_string(),
                    old_path: Some("old.txt".to_string()),
                    mode: FileMode::Rename,
                },
            ]
        );
    }

    /// GIVEN the status letters of a file line
    /// WHEN the line is parsed
    /// THEN a modification by any parent wins, and an unknown status fails.
    #[parameterized(
        merge_modified_and_deleted = { "::100644 100644 100644 1 2 3 DM", Some(FileMode::Modify) },
        type_change = { "100644 120000 1 2 T", Some(FileMode::New) },
        deleted = { "100644 000000 1 0 D", Some(FileMode::Delete) },
        unknown = { "100644 100644 1 2 X", None },
    )]
    fn the_status_sets_the_mode(prefix: &str, expected: Option<FileMode>) {
        let mode = format!("{prefix}\0file.txt")
            .parse::<PatchFileInfo>()
            .ok()
            .map(|file| file.mode);

        assert_eq!(mode, expected);
    }
}
