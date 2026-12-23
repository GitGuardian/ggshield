use std::borrow::Cow;
use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Take};
use std::path::{Path, PathBuf};

use gg_fs::{Cause as FileCause, ReadOptions, read_with};

use crate::git::FileMode;
use crate::scan_pipeline::decode::decode;

/// The largest size of a text in another encoding, in bytes, for one byte of the
/// same text in UTF-8: an ASCII character takes four bytes in UTF-32.
const MAX_ENCODING_RATIO: usize = 4;

/// Where a scannable comes from.
pub struct Origin {
    /// The name of the scannable in reports and API requests: a file path or a
    /// document id.
    pub name: String,
    /// The path that the JSON report shows as the file name, if it is not the name.
    pub path: Option<String>,
    /// Whether the name is the absolute path of a file on disk. The SARIF report then
    /// shows its `file://` URL in place of the name. Messages about skipped content
    /// show it too, except those for rejected documents and for files that git
    /// considers binary.
    pub on_disk: bool,
    /// The scan of the report that the scannable belongs to.
    pub scan: ReportScan,
    /// What a commit did to the file, for a file of a commit.
    pub mode: Option<FileMode>,
}

impl Origin {
    /// Returns the `file://` URL of a file on disk, or the name of another scannable.
    pub fn url_or_name(&self) -> Cow<'_, str> {
        if self.on_disk {
            Cow::Owned(file_url(&self.name))
        } else {
            Cow::Borrowed(&self.name)
        }
    }
}

/// The scan of a report that a scannable belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReportScan {
    /// The scan of the command, which the report lists at the top level under the
    /// command id.
    Command,
    /// A scan within the command scan, under `id`, such as the scan of one docset
    /// file or one commit.
    SubScan(String),
}

/// A scannable that is not scanned.
pub struct Skipped {
    /// Where the scannable comes from.
    pub origin: Origin,
    /// Why the scannable is not scanned.
    pub reason: SkipReason,
}

/// Why a scannable is not scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// The content is over `limit` bytes.
    TooLarge { limit: usize },
    /// The content is empty.
    Empty,
    /// The content cannot be read, for the given reason.
    Unreadable(String),
    /// The rest of an archive cannot be read, for the given reason. Its files are
    /// unknown, so the origin names the archive.
    Damaged(String),
    /// The document is over the `limit` bytes of a request.
    OverPayloadLimit { limit: usize },
    /// The API rejected the request of the document, with the message of the
    /// answer, which can concern another document of the request.
    Rejected(String),
    /// Git shows the file as binary, without its content. `known_format` tells
    /// whether its extension is the one of a binary format.
    Binary { known_format: bool },
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "content is over {limit} bytes"),
            Self::Empty => Ok(()),
            Self::Unreadable(reason) => f.write_str(reason),
            Self::Damaged(reason) => {
                write!(f, "it is damaged, and only a part was scanned ({reason})")
            }
            Self::OverPayloadLimit { limit } => {
                write!(f, "encoded content is over the {limit} bytes payload limit")
            }
            Self::Rejected(reason) => f.write_str(reason),
            Self::Binary { .. } => f.write_str("git considers it binary"),
        }
    }
}

/// Content to scan, read when the scanner asks for it.
pub struct Scannable {
    pub origin: Origin,
    source: Source,
}

/// Where the content of a scannable is read from.
enum Source {
    Text(String),
    Patch(String),
    File(PathBuf),
    FileSection(FileSection),
}

/// A part of a file, such as a file in a tar archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSection {
    /// The file that holds the section.
    pub path: PathBuf,
    /// Where the section starts, in bytes.
    pub offset: u64,
    /// The size of the section, in bytes.
    pub size: u64,
}

impl FileSection {
    /// Opens the file for reading the section only. Positions in the reader start at the
    /// section.
    pub fn open(&self) -> io::Result<Take<File>> {
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.offset))?;
        Ok(file.take(self.size))
    }

    /// Reads the section.
    pub fn read(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open()?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

/// What the content of a document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    /// The content of a file.
    File,
    /// The hunks of a patch, each starting with its `@@` header.
    Patch,
}

/// The content of a scannable after it is read.
pub struct Document {
    pub origin: Origin,
    pub content: String,
    pub kind: ContentKind,
}

impl Scannable {
    /// Returns a scannable for `content`, already in memory.
    pub fn text(origin: Origin, content: String) -> Self {
        Self {
            origin,
            source: Source::Text(content),
        }
    }

    /// Returns the scannable of the hunks of a patch, from `origin`.
    pub fn patch(origin: Origin, hunks: String) -> Self {
        Self {
            origin,
            source: Source::Patch(hunks),
        }
    }

    /// Returns the scannable of the file at `path`, from `origin`. The file is read
    /// when the scanner asks for its content.
    pub fn file(origin: Origin, path: PathBuf) -> Self {
        Self {
            origin,
            source: Source::File(path),
        }
    }

    /// Returns the scannable of `section`, from `origin`. The section is read when the
    /// scanner asks for its content, before it asks the input for its next item.
    pub fn file_section(origin: Origin, section: FileSection) -> Self {
        Self {
            origin,
            source: Source::FileSection(section),
        }
    }

    /// Returns the content, or why the scannable is skipped: content over
    /// `maximum_size` bytes of UTF-8, empty content, or a file that cannot be read
    /// or is not text.
    pub fn read(self, maximum_size: usize) -> Result<Document, Skipped> {
        let content = match self.source {
            Source::Text(content) => Ok((content, ContentKind::File)),
            Source::Patch(hunks) => Ok((hunks, ContentKind::Patch)),
            Source::File(path) => {
                read_file(&path, maximum_size).map(|content| (content, ContentKind::File))
            }
            Source::FileSection(section) => read_file_section(&section, maximum_size)
                .map(|content| (content, ContentKind::File)),
        };
        let reason = match content {
            Err(reason) => reason,
            Ok((content, _)) if content.len() > maximum_size => SkipReason::TooLarge {
                limit: maximum_size,
            },
            Ok((content, _)) if content.is_empty() => SkipReason::Empty,
            Ok((content, kind)) => {
                return Ok(Document {
                    origin: self.origin,
                    content,
                    kind,
                });
            }
        };
        Err(Skipped {
            origin: self.origin,
            reason,
        })
    }
}

/// Returns the `file://` URL of `path`, an absolute path.
fn file_url(path: &str) -> String {
    let path = if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_string()
    };
    let mut url = String::from("file://");
    // A Windows path starts with its drive.
    if !path.starts_with('/') {
        url.push('/');
    }
    // `Url::from_file_path` encodes fewer characters than Python, which would change
    // the URLs of the SARIF report.
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"_.-~/:".contains(&byte) {
            url.push(char::from(byte));
        } else {
            url.push_str(&format!("%{byte:02X}"));
        }
    }
    url
}

/// Returns the text of the file at `path`, or why it is skipped. A file over
/// `MAX_ENCODING_RATIO` times `maximum_size` bytes is not read.
fn read_file(path: &Path, maximum_size: usize) -> Result<String, SkipReason> {
    let options = ReadOptions {
        cap: maximum_encoded_size(maximum_size),
        ..ReadOptions::default()
    };
    let bytes = read_with(path, &options).map_err(|error| match error.cause() {
        FileCause::TooLarge { .. } => SkipReason::TooLarge {
            limit: maximum_size,
        },
        _ if error.kind() == ErrorKind::NotFound => {
            SkipReason::Unreadable("file not found".to_string())
        }
        cause => SkipReason::Unreadable(cause.to_string()),
    })?;
    decode_file(&bytes)
}

/// Returns the text of `section`, or why it is skipped. A section over
/// `MAX_ENCODING_RATIO` times `maximum_size` bytes is not read.
fn read_file_section(section: &FileSection, maximum_size: usize) -> Result<String, SkipReason> {
    check_encoded_size(section.size, maximum_size)?;
    let bytes = section
        .read()
        .map_err(|error| SkipReason::Unreadable(error.to_string()))?;
    decode_file(&bytes)
}

/// Fails if a file of `size` bytes is too large to be read, because its text cannot be
/// within `maximum_size` bytes of UTF-8.
pub fn check_encoded_size(size: u64, maximum_size: usize) -> Result<(), SkipReason> {
    if size > maximum_encoded_size(maximum_size) {
        return Err(SkipReason::TooLarge {
            limit: maximum_size,
        });
    }
    Ok(())
}

/// Returns the largest size in bytes of a file whose text can be within `maximum_size`
/// bytes of UTF-8.
fn maximum_encoded_size(maximum_size: usize) -> u64 {
    maximum_size.saturating_mul(MAX_ENCODING_RATIO) as u64
}

/// Returns the text of a file from its content, or that it is not text.
fn decode_file(bytes: &[u8]) -> Result<String, SkipReason> {
    decode(bytes).ok_or_else(|| SkipReason::Unreadable("can't detect encoding".to_string()))
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    fn origin() -> Origin {
        Origin {
            name: "config.py".to_string(),
            path: None,
            on_disk: false,
            scan: ReportScan::Command,
            mode: None,
        }
    }

    fn outcome(scannable: Scannable, maximum_size: usize) -> Result<String, SkipReason> {
        scannable
            .read(maximum_size)
            .map(|document| document.content)
            .map_err(|skipped| skipped.reason)
    }

    /// GIVEN the path of a file on Windows
    /// WHEN its URL is built
    /// THEN it has three slashes before the drive and `/` as the separator.
    #[cfg(windows)]
    #[test]
    fn the_url_of_a_windows_file_starts_with_its_drive() {
        assert_eq!(
            file_url(r"C:\work dir\a.env"),
            "file:///C:/work%20dir/a.env"
        );
    }

    /// GIVEN a file on disk whose path has special characters
    /// WHEN its URL is built
    /// THEN the characters that Python encodes are encoded.
    #[test]
    fn the_url_of_a_file_is_encoded_as_in_python() {
        assert_eq!(
            file_url("/(g)/[id]/+p@x,y=1&é~.txt"),
            "file:///%28g%29/%5Bid%5D/%2Bp%40x%2Cy%3D1%26%C3%A9~.txt"
        );
    }

    /// GIVEN a text and a size limit
    /// WHEN it is read
    /// THEN it is skipped when empty or over the limit, and read otherwise.
    #[parameterized(
        within_the_limit = { "key = 1", 7, Ok("key = 1".to_string()) },
        over_the_limit = { "key = 1", 6, Err(SkipReason::TooLarge { limit: 6 }) },
        empty = { "", 7, Err(SkipReason::Empty) },
        only_whitespace = { "\n", 7, Ok("\n".to_string()) },
    )]
    fn a_text_is_skipped_when_empty_or_too_large(
        content: &str,
        maximum_size: usize,
        expected: Result<String, SkipReason>,
    ) {
        let scannable = Scannable::text(origin(), content.to_string());

        assert_eq!(outcome(scannable, maximum_size), expected);
    }
}
