//! The changes of each file in a patch that git printed.
use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

/// The start of each diff of a patch.
static DIFF_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("(?m)^diff ").expect("valid diff pattern"));

/// The line that git prints in place of the hunks of a binary file.
static BINARY_DIFF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(Binary files .* differ|GIT binary patch)$").expect("valid binary pattern")
});

/// The path of a file in the `diff --git` line, the only line that names a
/// binary file.
static GIT_DIFF_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^--git a/.* b/(.*)$").expect("valid name pattern"));

/// The path in the `--- a/` line. Git sometimes ends it with a tab.
static OLD_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^--- a/(.*?)\t?$").expect("valid old name pattern"));

/// The path in the `+++ b/` line. Git sometimes ends it with a tab.
static NEW_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\+\+\+ b/(.*?)\t?$").expect("valid new name pattern"));

/// The header of a hunk of a merge, with one `@` more than parents.
static MULTI_PARENT_HUNK_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?P<at>@@+) (?P<from>-\d+(?:,\d+)?) .* (?P<to>\+\d+(?:,\d+)?) @@+(?P<trailing>.+)?",
    )
    .expect("valid hunk header pattern")
});

/// The changes of one file, with the hunks in single-parent form.
#[derive(Debug, PartialEq, Eq)]
pub struct FilePatch {
    /// The path after the change, relative to the root of the working tree.
    pub path: String,
    /// The hunks, starting with the first `@@` line.
    pub content: String,
}

/// An entry of a patch.
#[derive(Debug, PartialEq, Eq)]
pub enum PatchEntry {
    /// A file with changes as text.
    File(FilePatch),
    /// A file that git shows as binary, without its changes. The path is `None`
    /// when the patch does not name it.
    Binary(Option<String>),
}

/// Why a patch could not be parsed.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct PatchParseError(String);

/// Splits the output of `git diff --staged --raw -z --patch` into its entries.
///
/// A file for which `is_excluded` is true has no entry and is not looked up in
/// the raw header. A file without hunks that git does not show as binary has no
/// entry.
pub fn parse_patch(
    output: &str,
    is_excluded: impl Fn(&str) -> bool,
) -> Result<Vec<PatchEntry>, PatchParseError> {
    let Some((header, rest)) = output.split_once("\0diff ") else {
        return Ok(Vec::new());
    };
    // Each file line of the raw header starts with `:`.
    let header_paths = header
        .strip_prefix(':')
        .unwrap_or(header)
        .split("\0:")
        .map(header_path)
        .collect::<Result<HashSet<_>, _>>()?;

    let mut entries = Vec::new();
    for diff in DIFF_START.split(rest) {
        let Some(hunks_start) = diff.find("\n@@").map(|index| index + 1) else {
            if BINARY_DIFF.is_match(diff) {
                let name = GIT_DIFF_NAME
                    .captures(diff)
                    .map(|captures| captures[1].to_string());
                if !name.as_deref().is_some_and(&is_excluded) {
                    entries.push(PatchEntry::Binary(name));
                }
            }
            continue;
        };
        let (diff_header, content) = diff.split_at(hunks_start);
        let path = normalize_path(diff_path(diff_header)?);
        // Excluded before the lookup in the raw header: a filter of the entries
        // afterwards would fail on a file the header lacks.
        if is_excluded(&path) {
            continue;
        }
        if !header_paths.contains(&path) {
            return Err(PatchParseError(format!(
                "{path} is missing from the raw header"
            )));
        }
        let content = match content.starts_with("@@@") {
            true => convert_multi_parent_diff(content)?,
            false => content.to_string(),
        };
        entries.push(PatchEntry::File(FilePatch { path, content }));
    }
    Ok(entries)
}

/// Returns the path of a file line of the raw header: the modes, the SHAs and the
/// status letters, then the path, then the new path for a rename or a copy. A
/// merge has one status letter per parent. The status must hold one of the letters
/// M, U, C, A, T, R and D.
fn header_path(line: &str) -> Result<String, PatchParseError> {
    let mut fields = line.trim_end_matches('\0').split('\0');
    let prefix = fields.next().unwrap_or_default();
    let Some(path) = fields.next() else {
        return Err(PatchParseError(
            "not enough values to unpack (expected at least 2, got 1)".to_string(),
        ));
    };
    let path = fields.next().unwrap_or(path);
    let status = prefix
        .rsplit(' ')
        .next()
        .unwrap_or_default()
        .trim_end_matches(|character: char| character.is_ascii_digit());
    if !status.contains(['M', 'U', 'C', 'A', 'T', 'R', 'D']) {
        return Err(PatchParseError(format!(
            "Can't parse header line {line}: unknown status {status}"
        )));
    }
    Ok(normalize_path(path))
}
/// Returns the path that a diff applies to, from its `+++` line or, for a
/// deleted file, its `---` line.
fn diff_path(diff_header: &str) -> Result<&str, PatchParseError> {
    NEW_NAME
        .captures(diff_header)
        .or_else(|| OLD_NAME.captures(diff_header))
        .and_then(|captures| captures.get(1))
        .map(|path| path.as_str())
        .ok_or_else(|| PatchParseError(format!("Could not find old path in {diff_header:?}")))
}

/// Returns `path` without empty and `.` components.
fn normalize_path(path: &str) -> String {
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

/// Returns the hunks of a merge as hunks against the first parent. A line added
/// by another parent becomes context, a line removed from another parent is left
/// out.
fn convert_multi_parent_diff(content: &str) -> Result<String, PatchParseError> {
    let mut lines = split_lines(content).into_iter();
    let header = lines.next().unwrap_or_default();
    let captures = MULTI_PARENT_HUNK_HEADER.captures(header).ok_or_else(|| {
        PatchParseError(format!(
            "Failed to parse multi-parent hunk header '{header}'"
        ))
    })?;
    let parent_count = captures["at"].len() - 1;
    let mut output = vec![format!(
        "@@ {} {} @@{}",
        &captures["from"],
        &captures["to"],
        captures
            .name("trailing")
            .map_or("", |trailing| trailing.as_str())
    )];
    for line in lines {
        let split = line
            .char_indices()
            .nth(parent_count)
            .map_or(line.len(), |(index, _)| index);
        let (columns, text) = line.split_at(split);
        let marker = if columns.starts_with('-') {
            '-'
        } else if columns.starts_with('+') {
            '+'
        } else if columns.contains('-') && !columns.contains('+') {
            continue;
        } else {
            ' '
        };
        output.push(format!("{marker}{text}"));
    }
    Ok(output.join("\n"))
}

/// Splits `text` into lines at `\n`, `\r\n`, `\r`, U+000B, U+000C, U+001C to
/// U+001E, U+0085, U+2028 and U+2029. A boundary at the end of `text` gives no
/// empty last line.
fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut characters = text.char_indices().peekable();
    while let Some((index, character)) = characters.next() {
        let is_boundary = matches!(
            character,
            '\n' | '\r'
                | '\x0b'
                | '\x0c'
                | '\x1c'
                | '\x1d'
                | '\x1e'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if !is_boundary {
            continue;
        }
        lines.push(&text[start..index]);
        let mut end = index + character.len_utf8();
        if character == '\r'
            && let Some((next, '\n')) = characters.peek().copied()
        {
            characters.next();
            end = next + 1;
        }
        start = end;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    const NEW_FILE: &str = ":000000 100644 0000000 1234567 A\0config.env\0\0diff --git a/config.env b/config.env\n\
        new file mode 100644\nindex 0000000..1234567\n--- /dev/null\n+++ b/config.env\n@@ -0,0 +1 @@\n+KEY=value";

    /// GIVEN the patch of a new file
    /// WHEN it is parsed
    /// THEN its entry has the path and the hunks.
    #[test]
    fn a_new_file_has_its_hunks() {
        let entries = parse_patch(NEW_FILE, |_| false).expect("valid patch");

        assert_eq!(
            entries,
            [PatchEntry::File(FilePatch {
                path: "config.env".to_string(),
                content: "@@ -0,0 +1 @@\n+KEY=value".to_string(),
            })]
        );
    }

    /// GIVEN the patch of a new file that is excluded
    /// WHEN it is parsed
    /// THEN it has no entry.
    #[test]
    fn an_excluded_file_has_no_entry() {
        let entries = parse_patch(NEW_FILE, |path| path == "config.env").expect("valid patch");

        assert_eq!(entries, []);
    }

    /// GIVEN a patch whose file lines have no `b/` prefix
    /// WHEN it is parsed
    /// THEN it fails.
    #[test]
    fn a_patch_without_prefixes_fails() {
        let patch = NEW_FILE.replace("+++ b/", "+++ ");

        let error = parse_patch(&patch, |_| false).expect_err("no prefix");

        assert!(
            error.to_string().starts_with("Could not find old path"),
            "unexpected error: {error}"
        );
    }

    /// GIVEN the patch of a binary file
    /// WHEN it is parsed
    /// THEN its entry is binary, with its path.
    #[test]
    fn a_binary_file_is_named() {
        let patch = ":000000 100644 0000000 1234567 A\0image.png\0\0diff --git a/image.png b/image.png\n\
            new file mode 100644\nindex 0000000..1234567\nBinary files /dev/null and b/image.png differ";

        let entries = parse_patch(patch, |_| false).expect("valid patch");

        assert_eq!(entries, [PatchEntry::Binary(Some("image.png".to_string()))]);
    }

    /// GIVEN the hunk of a merge with two parents
    /// WHEN it is converted
    /// THEN the lines of the first parent keep their marker, the lines added by
    /// the other parent become context and the lines it removed are left out.
    #[parameterized(
        first_parent = { "@@@ -1,2 -1,2 +1,2 @@@\n- a\n+ b\n  c", "@@ -1,2 +1,2 @@\n-a\n+b\n c" },
        other_parent = { "@@@ -1,2 -1,2 +1,2 @@@ ctx\n -a\n +b", "@@ -1,2 +1,2 @@ ctx\n b" },
    )]
    fn merge_hunks_become_single_parent(content: &str, expected: &str) {
        assert_eq!(
            convert_multi_parent_diff(content).expect("valid hunk"),
            expected
        );
    }
}
