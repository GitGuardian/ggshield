use std::fmt;
use std::path::PathBuf;

/// Where a scannable comes from.
pub enum Origin {
    /// A file on disk.
    File { path: PathBuf },
    /// A document of a docset file.
    Document { docset: PathBuf, id: String },
}

impl Origin {
    /// Returns the name of the scannable: the path of a file, or the id of a document.
    pub fn filename(&self) -> String {
        match self {
            Self::File { path } => path.to_string_lossy().into_owned(),
            Self::Document { id, .. } => id.clone(),
        }
    }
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
    /// The API rejected the document, with its message.
    Rejected(String),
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
}

/// The content of a scannable after it is read.
pub struct Document {
    pub origin: Origin,
    pub content: String,
}

impl Scannable {
    /// Returns a scannable for `content`, already in memory.
    pub fn text(origin: Origin, content: String) -> Self {
        Self {
            origin,
            source: Source::Text(content),
        }
    }

    /// Returns the content, or why the scannable is skipped: content over
    /// `maximum_size` bytes, or empty content.
    pub fn read(self, maximum_size: usize) -> Result<Document, Skipped> {
        let Source::Text(content) = self.source;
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
        })
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    fn origin() -> Origin {
        Origin::File {
            path: PathBuf::from("config.py"),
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
