use std::fmt;

use crate::git::FileMode;

/// Where a scannable comes from.
pub struct Origin {
    /// The name of the scannable in reports and API requests: a file path or a
    /// document id.
    pub name: String,
    /// The path that the JSON report shows as the file name, if it is not the name.
    pub path: Option<String>,
    /// The scan of the report that the scannable belongs to.
    pub scan: ReportScan,
    /// What a commit did to the file, for a file of a commit.
    pub mode: Option<FileMode>,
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

    /// Returns the content, or why the scannable is skipped: content over
    /// `maximum_size` bytes, or empty content.
    pub fn read(self, maximum_size: usize) -> Result<Document, Skipped> {
        let (content, kind) = match self.source {
            Source::Text(content) => (content, ContentKind::File),
            Source::Patch(hunks) => (hunks, ContentKind::Patch),
        };
        if content.len() > maximum_size {
            return Err(Skipped {
                origin: self.origin,
                reason: SkipReason::TooLarge {
                    limit: maximum_size,
                },
            });
        }
        if content.is_empty() {
            return Err(Skipped {
                origin: self.origin,
                reason: SkipReason::Empty,
            });
        }
        Ok(Document {
            origin: self.origin,
            content,
            kind,
        })
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    fn origin() -> Origin {
        Origin {
            name: "config.py".to_string(),
            path: None,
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
