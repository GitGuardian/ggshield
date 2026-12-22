use serde::{Deserialize, Serialize};

use crate::cache::CacheKey;
use crate::cache::auth_check::AuthCheck;
use crate::error::Error;
pub use crate::scan_pipeline::scanner::api_scanner::ApiScanner;
use crate::scan_pipeline::{Layer, Origin, ScanCache, ScanInput, Secret, Skipped, SubScan};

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

impl From<&AuthCheck> for ScanLimits {
    /// Returns the limits that `check` reports, with the default of each limit that
    /// it does not hold.
    fn from(check: &AuthCheck) -> Self {
        let default = Self::default();
        let preferences = check.secret_scan_preferences;
        Self {
            maximum_document_size: preferences
                .map_or(default.maximum_document_size, |preferences| {
                    preferences.maximum_document_size
                }),
            maximum_documents_per_scan: preferences
                .map_or(default.maximum_documents_per_scan, |preferences| {
                    preferences.maximum_documents_per_scan
                }),
            maximum_payload_size: check
                .maximum_payload_size
                .unwrap_or(default.maximum_payload_size),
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
    /// A sub-scan starts. The events of its scannables follow it.
    SubScan(SubScan),
    /// A layer of a Docker image starts. The events of its scannables follow it.
    Layer(Layer),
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

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;
    use crate::cache::auth_check::ScanPreferences;

    /// GIVEN a check with or without the limits of the instance
    /// WHEN the scan limits are read from it
    /// THEN each limit of the check applies, and the default replaces each missing one.
    #[parameterized(
        all_limits = {
            Some(4_096),
            Some(ScanPreferences { maximum_document_size: 1_024, maximum_documents_per_scan: 4 }),
            ScanLimits { maximum_document_size: 1_024, maximum_documents_per_scan: 4, maximum_payload_size: 4_096 },
        },
        payload_size_only = {
            Some(4_096),
            None,
            ScanLimits { maximum_payload_size: 4_096, ..ScanLimits::default() },
        },
        no_limits = { None, None, ScanLimits::default() },
    )]
    fn the_limits_of_a_check_replace_the_defaults(
        maximum_payload_size: Option<usize>,
        secret_scan_preferences: Option<ScanPreferences>,
        expected: ScanLimits,
    ) {
        let check = AuthCheck {
            maximum_payload_size,
            secret_scan_preferences,
            ..AuthCheck::default()
        };

        assert_eq!(ScanLimits::from(&check), expected);
    }
}
