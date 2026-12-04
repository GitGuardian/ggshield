use serde::{Deserialize, Serialize};

use crate::error::Error;
pub use crate::scan_pipeline::scanner::api_scanner::ApiScanner;
use crate::scan_pipeline::{CacheKey, Origin, ScanCache, ScanInput, Secret, Skipped};

mod api_scanner;

/// Scans content for secrets.
#[derive(Debug)]
pub enum Scanner {
    /// Scans with the GitGuardian API.
    Api(ApiScanner),
}

impl Scanner {
    /// Scans the content of `input`, reusing fresh results from `cache` when one is
    /// given.
    ///
    /// The first event describes the scanner. Then each scannable yields one event,
    /// except a group the scanner could not scan, which yields one error event. An
    /// error of the input is yielded as is.
    pub fn scan<'scan, I: ScanInput>(
        &'scan self,
        input: I,
        cache: Option<&'scan ScanCache>,
    ) -> impl Iterator<Item = Result<ScanEvent, Error>> + use<'scan, I> {
        match self {
            Self::Api(scanner) => scanner.scan(input, cache),
        }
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

impl Default for ScanLimits {
    /// Returns the limits of an instance that does not state its own.
    fn default() -> Self {
        Self {
            maximum_document_size: 1_048_576,
            maximum_documents_per_scan: 20,
            maximum_payload_size: 2_621_440,
        }
    }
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
