use serde::Serialize;

use crate::error::Error;
use crate::git::Author;
use crate::scan_pipeline::{Origin, Scannable, Skipped};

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
    /// its scannables. An error ends the scan, while an [`InputItem::Failed`] does not.
    fn scannables(self) -> impl Iterator<Item = Result<InputItem, Error>>;
}

/// An item of an input.
pub enum InputItem {
    /// Content to scan.
    Scannable(Scannable),
    /// Content the input cannot provide.
    Skipped(Skipped),
    /// Content that should have been scanned and that the input failed to read. The scan
    /// goes on, and counts it as a scan failure.
    Failed {
        /// Where the content comes from.
        origin: Origin,
        /// Why the content cannot be read.
        error: Error,
    },
    /// The start of a sub-scan. The scannables of the sub-scan follow it.
    SubScan(SubScan),
    /// The start of a layer of a Docker image. The scannables of the layer follow it,
    /// and are sent in requests of their own.
    Layer(Layer),
}

/// A layer of a Docker image. The reports do not show it.
#[derive(Debug, Clone)]
pub struct Layer {
    /// The digest of the uncompressed layer, such as `sha256:340e…`.
    pub id: String,
    /// Whether an earlier scan found the layer without secrets. No scannable follows
    /// such a layer.
    pub already_scanned: bool,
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
