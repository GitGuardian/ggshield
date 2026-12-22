use serde::Serialize;

use crate::error::Error;
use crate::git::Author;
use crate::scan_pipeline::{Scannable, Skipped};

/// The content a command scans.
///
/// An input yields scannables without reading them, so that the scanner can skip
/// content over its size limit before reading it.
pub trait ScanInput {
    /// What a scan reports about the input. It serializes to a structure of strings,
    /// numbers and booleans.
    type Metadata: Serialize;

    /// The type of the scan, as reports name it.
    const SCAN_TYPE: &'static str;

    /// Returns the metadata of the input.
    fn metadata(&self) -> Self::Metadata;

    /// Returns the id of the scan in the JSON report, or `None` for the id of the
    /// command.
    fn report_id(&self) -> Option<String> {
        None
    }

    /// Returns the number of steps of the progress bar, if the input knows it
    /// without reading its content: its sub-scans if its scannables belong to
    /// sub-scans, or else its scannables.
    fn total(&self) -> Option<usize>;

    /// Returns the scannables of the input, and the content it cannot provide. An
    /// input whose scannables belong to sub-scans announces each sub-scan before
    /// its scannables. An error ends the scan.
    fn scannables(self) -> impl Iterator<Item = Result<InputItem, Error>>;
}

/// An item of an input.
pub enum InputItem {
    /// Content to scan.
    Scannable(Scannable),
    /// Content the input cannot provide.
    Skipped(Skipped),
    /// The start of a sub-scan. The scannables of the sub-scan follow it.
    SubScan(SubScan),
}

/// A scan within the command scan, such as the scan of one commit, as the reports
/// describe it.
#[derive(Debug, Clone)]
pub struct SubScan {
    /// The id of the sub-scan, as `ReportScan::SubScan` holds it.
    pub id: String,
    /// The author of the commit, for the sub-scan of a commit.
    pub author: Option<Author>,
}
