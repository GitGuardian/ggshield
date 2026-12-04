use std::iter::Empty;

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::scan_pipeline::{CacheKey, Origin, ScanCache, ScanInput, Secret, Skipped};

/// Scans content for secrets. It has no variant yet.
#[derive(Debug)]
pub enum Scanner {}

impl Scanner {
    /// Scans the content of `input`, reusing fresh results from `cache` when one is
    /// given.
    ///
    /// The first event describes the scanner. Then each scannable yields one event,
    /// except a group the scanner could not scan, which yields one error event. An
    /// error of the input is yielded as is.
    pub fn scan<I: ScanInput>(
        &self,
        _input: I,
        _cache: Option<&ScanCache>,
    ) -> Empty<Result<ScanEvent, Error>> {
        match *self {}
    }
}
/// What a report shows about the scanner of a scan.
#[derive(Debug, Clone, Default)]
pub struct ScannerInfo {
    /// The version of the secrets engine, if the scanner knows it.
    pub secrets_engine_version: Option<String>,
}

/// The limits of an instance for scan requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanLimits {
    /// The size of the largest document, in bytes.
    pub maximum_document_size: usize,
    /// The largest number of documents in one request.
    pub maximum_documents_per_scan: usize,
    /// The size of the largest request body, in bytes.
    pub maximum_payload_size: usize,
}

/// What a scanner reports about itself, or for a scannable or a group of
/// scannables.
pub enum ScanEvent {
    /// The scan started, with what the report shows about the scanner.
    Started(ScannerInfo),
    /// A scannable was scanned, or its result was read from the cache.
    Scanned(Scanned),
    /// A scannable was not scanned.
    Skipped(Skipped),
    /// A group of scannables could not be scanned.
    Error {
        /// Where the scannables of the group come from.
        files: Vec<Origin>,
        /// Why the group could not be scanned.
        error: Error,
    },
}

/// The result of a scannable, from a scan or from the cache.
pub struct Scanned {
    /// Where the scannable comes from.
    pub origin: Origin,
    /// The secrets found in the scannable.
    pub secrets: Vec<Secret>,
    /// The ignored secrets left out of `secrets`.
    pub ignored_secrets: Vec<Secret>,
    /// The cache key of the result. `None` if the result was read from the cache.
    pub cache_key: Option<CacheKey>,
}
