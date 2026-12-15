//! The AWS profile of a honeytoken, in an INI file such as `~/.aws/credentials`.
//! The file is edited line by line, so that the other profiles and the comments
//! stay as they are.

use std::path::Path;

use crate::honeytoken::PlacementError;
use crate::honeytoken::placement::{FileEdit, Overwrite, RemoveDecision};

const ACCESS_KEY: &str = "aws_access_key_id";
const SECRET_KEY: &str = "aws_secret_access_key";

/// The AWS credentials of a honeytoken.
#[derive(Debug, Clone, Copy)]
pub struct AwsCredentials<'token> {
    pub access_key_id: &'token str,
    pub secret_key: &'token str,
}

/// Returns the content of the file `text` at `path` with the profile `section`
/// holding `credentials`. A profile of that name with other credentials is
/// replaced only with `Overwrite::Force`.
pub fn with_profile(
    text: &str,
    path: &Path,
    section: &str,
    credentials: AwsCredentials,
    overwrite: Overwrite,
) -> Result<FileEdit, PlacementError> {
    let ini = IniFile::parse(text, path)?;
    let Some(existing) = ini.section(section) else {
        return Ok(FileEdit::Write(ini.with_section(section, credentials)));
    };
    if existing.value(ACCESS_KEY) == Some(credentials.access_key_id)
        && existing.value(SECRET_KEY) == Some(credentials.secret_key)
    {
        return Ok(FileEdit::Unchanged);
    }
    if overwrite == Overwrite::Refuse {
        return Err(PlacementError::ForeignProfile {
            profile: section.to_owned(),
            path: path.to_owned(),
        });
    }
    let with_access_key = ini.with_option(section, ACCESS_KEY, credentials.access_key_id);
    let ini = IniFile::parse(&with_access_key, path)?;
    Ok(FileEdit::Write(ini.with_option(
        section,
        SECRET_KEY,
        credentials.secret_key,
    )))
}

/// Returns the content of the file `text` at `path` without the profile
/// `section`. With `expected_access_key_id`, a profile holding another access
/// key is kept.
pub fn without_profile(
    text: &str,
    path: &Path,
    section: &str,
    expected_access_key_id: Option<&str>,
) -> Result<RemoveDecision, PlacementError> {
    let ini = IniFile::parse(text, path)?;
    let Some(existing) = ini.section(section) else {
        return Ok(RemoveDecision::AlreadyAbsent);
    };
    if let Some(expected) = expected_access_key_id
        && existing.value(ACCESS_KEY) != Some(expected)
    {
        return Ok(RemoveDecision::ForeignKept);
    }
    let remaining = ini.without_section(section);
    if remaining.trim().is_empty() {
        Ok(RemoveDecision::Delete)
    } else {
        Ok(RemoveDecision::Write(remaining))
    }
}

/// An INI file, with the position of each section and option.
#[derive(Debug)]
struct IniFile<'text> {
    lines: Vec<&'text str>,
    sections: Vec<Section<'text>>,
}

/// A section: its header line, and the lines up to the next header.
#[derive(Debug)]
struct Section<'text> {
    name: &'text str,
    header: usize,
    /// The index of the line after the section.
    end: usize,
    options: Vec<IniOption<'text>>,
}

/// An option of a section, with its continuation lines.
#[derive(Debug)]
struct IniOption<'text> {
    /// The key as written in the file.
    key: &'text str,
    value: String,
    line: usize,
    /// The index of the line after the option.
    end: usize,
}

impl<'text> IniFile<'text> {
    /// Parses `text`, read from `path`, with the rules of Python's `configparser`.
    fn parse(text: &'text str, path: &Path) -> Result<Self, PlacementError> {
        let lines: Vec<&str> = text.lines().collect();
        // The error names the kind of problem and its line, but not the line, which
        // may hold a secret.
        let invalid = |kind: &str, index: usize| PlacementError::InvalidIni {
            path: path.to_owned(),
            location: format!("{kind} at line {}", index + 1),
        };
        let mut sections: Vec<Section> = Vec::new();
        let mut option_indent: Option<usize> = None;
        let mut first_parsing_error = None;
        for (index, line) in lines.iter().enumerate() {
            let stripped = line.trim();
            if stripped.is_empty() || stripped.starts_with('#') || stripped.starts_with(';') {
                option_indent = None;
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if let (Some(option_indent), Some(section)) = (option_indent, sections.last_mut())
                && indent > option_indent
                && let Some(option) = section.options.last_mut()
            {
                option.value.push('\n');
                option.value.push_str(stripped);
                option.end = index + 1;
                section.end = index + 1;
                continue;
            }
            if let Some(name) = header_name(stripped) {
                if sections.iter().any(|section| section.name == name) {
                    return Err(invalid("DuplicateSectionError", index));
                }
                sections.push(Section {
                    name,
                    header: index,
                    end: index + 1,
                    options: Vec::new(),
                });
                option_indent = None;
                continue;
            }
            let Some(section) = sections.last_mut() else {
                return Err(invalid("MissingSectionHeaderError", index));
            };
            section.end = index + 1;
            let Some((key, value)) = split_option(stripped) else {
                first_parsing_error.get_or_insert(index);
                option_indent = None;
                continue;
            };
            if section
                .options
                .iter()
                .any(|option| option.key.eq_ignore_ascii_case(key))
            {
                return Err(invalid("DuplicateOptionError", index));
            }
            section.options.push(IniOption {
                key,
                value: value.to_owned(),
                line: index,
                end: index + 1,
            });
            option_indent = Some(indent);
        }
        if let Some(index) = first_parsing_error {
            return Err(invalid("ParsingError", index));
        }
        // Comments and blank lines up to the next header belong to a section.
        let headers: Vec<usize> = sections.iter().map(|section| section.header).collect();
        for (section, next_header) in sections
            .iter_mut()
            .zip(headers.into_iter().skip(1).chain([lines.len()]))
        {
            section.end = next_header;
        }
        Ok(Self { lines, sections })
    }

    fn section(&self, name: &str) -> Option<&Section<'text>> {
        self.sections.iter().find(|section| section.name == name)
    }

    /// Returns the text with a new section `name` holding `credentials`, at the end.
    fn with_section(&self, name: &str, credentials: AwsCredentials) -> String {
        let mut text = self.render(&self.lines);
        text.push_str(&format!(
            "[{name}]\n{ACCESS_KEY} = {}\n{SECRET_KEY} = {}\n",
            credentials.access_key_id, credentials.secret_key
        ));
        text
    }

    /// Returns the text with the option `key` of the section `name` set to
    /// `value`. A missing option is added after the last option of the section.
    fn with_option(&self, name: &str, key: &str, value: &str) -> String {
        let mut lines: Vec<String> = self.lines.iter().map(|line| (*line).to_owned()).collect();
        if let Some(section) = self.section(name) {
            match section
                .options
                .iter()
                .find(|option| option.key.eq_ignore_ascii_case(key))
            {
                Some(option) => {
                    let line = format!("{} = {value}", option.key);
                    lines.splice(option.line..option.end, [line]);
                }
                None => {
                    let after = section
                        .options
                        .last()
                        .map_or(section.header + 1, |option| option.end);
                    lines.insert(after, format!("{key} = {value}"));
                }
            }
        }
        self.render(&lines)
    }

    /// Returns the text without the section `name` and the lines that belong to it.
    fn without_section(&self, name: &str) -> String {
        let mut lines = self.lines.clone();
        if let Some(section) = self.section(name) {
            lines.drain(section.header..section.end);
        }
        self.render(&lines)
    }

    fn render(&self, lines: &[impl AsRef<str>]) -> String {
        lines
            .iter()
            .map(|line| format!("{}\n", line.as_ref()))
            .collect()
    }
}

impl Section<'_> {
    /// Returns the value of the option `key`.
    fn value(&self, key: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|option| option.key.eq_ignore_ascii_case(key))
            .map(|option| option.value.as_str())
    }
}

/// Returns the name of the section that the line `stripped` starts, if it is a
/// header.
fn header_name(stripped: &str) -> Option<&str> {
    let inner = stripped.strip_prefix('[')?;
    let end = inner.rfind(']')?;
    let name = &inner[..end];
    if name.is_empty() { None } else { Some(name) }
}

/// Returns the key and the value of the option line `stripped`, split at the
/// first `=` or `:`.
fn split_option(stripped: &str) -> Option<(&str, &str)> {
    let delimiter = stripped.find(['=', ':'])?;
    let key = stripped[..delimiter].trim_end();
    if key.is_empty() {
        return None;
    }
    Some((key, stripped[delimiter + 1..].trim()))
}
