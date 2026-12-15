use gitguardian_api::models::secret_incident::SecretIncident;
use gitguardian_api::models::validity::Validity;
use serde::Serialize;

use crate::scan_pipeline::IgnoreKind;

/// The report of a whole scan.
#[derive(Serialize)]
pub(super) struct JsonReport<'a> {
    #[serde(flatten)]
    pub(super) scan: JsonScan<'a>,
    pub(super) secrets_engine_version: Option<&'a str>,
}

/// A scan, with its results and the scans it contains.
#[derive(Serialize)]
pub(super) struct JsonScan<'a> {
    pub(super) id: String,
    #[serde(rename = "type")]
    pub(super) scan_type: &'static str,
    #[serde(
        rename = "entities_with_incidents",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) results: Option<&'a [JsonResult]>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub(super) errors: &'a [JsonError],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) scans: Vec<JsonScan<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) extra_info: Option<JsonCommitInfo<'a>>,
    pub(super) total_incidents: usize,
    pub(super) total_occurrences: usize,
}

impl<'a> JsonScan<'a> {
    /// Returns the scan `id` of type `scan_type` with `results`.
    pub(super) fn new(id: String, scan_type: &'static str, results: &'a [JsonResult]) -> Self {
        Self {
            id,
            scan_type,
            total_incidents: results.iter().map(|result| result.total_incidents).sum(),
            total_occurrences: results.iter().map(|result| result.total_occurrences).sum(),
            results: Some(results),
            errors: &[],
            scans: Vec::new(),
            extra_info: None,
        }
    }
}

/// The author of the commit of a scan.
#[derive(Serialize)]
pub(super) struct JsonCommitInfo<'a> {
    pub(super) author: &'a str,
    pub(super) email: &'a str,
    pub(super) date: &'a str,
}

/// The incidents found in one scanned document.
#[derive(Serialize)]
pub(super) struct JsonResult {
    pub(super) filename: String,
    pub(super) mode: &'static str,
    pub(super) incidents: Vec<JsonIncident>,
    pub(super) total_incidents: usize,
    pub(super) total_occurrences: usize,
}

/// The secrets of a document that share an ignore hash.
#[derive(Serialize)]
pub(super) struct JsonIncident {
    pub(super) policy: String,
    pub(super) occurrences: Vec<JsonOccurrence>,
    #[serde(rename = "type")]
    pub(super) detector: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) detector_documentation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) validity: Option<Validity>,
    pub(super) ignore_sha: String,
    pub(super) total_occurrences: usize,
    pub(super) incident_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) incident_details: Option<Box<SecretIncident>>,
    pub(super) known_secret: bool,
    pub(super) ignore_reason: Option<JsonIgnoreReason>,
    pub(super) secret_vaulted: bool,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub(super) vault: Option<JsonVault>,
}

/// Why a secret does not fail the scan.
#[derive(Serialize)]
pub(super) struct JsonIgnoreReason {
    pub(super) kind: IgnoreKind,
    pub(super) detail: Option<String>,
}

/// Where a vault stores a secret.
#[derive(Serialize)]
pub(super) struct JsonVault {
    pub(super) vault_type: Option<String>,
    pub(super) vault_name: Option<String>,
    pub(super) vault_path: Option<String>,
    pub(super) vault_path_count: Option<u32>,
}

/// One match of a secret.
#[derive(Serialize)]
pub(super) struct JsonOccurrence {
    #[serde(rename = "match")]
    pub(super) value: String,
    #[serde(rename = "type")]
    pub(super) match_type: String,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub(super) position: Option<JsonPosition>,
}

/// The position of a match: 1-based lines and 0-based columns, with `index_end`
/// after the last character. The `index_*` fields hold columns, not document offsets.
/// In a patch, the lines are numbers of the file, before the change if the line
/// has one, and the `pre_*` and `post_*` fields hold the numbers before and after
/// the change.
#[derive(Serialize)]
pub(super) struct JsonPosition {
    pub(super) line_start: usize,
    pub(super) line_end: usize,
    pub(super) index_start: usize,
    pub(super) index_end: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) pre_line_start: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) pre_line_end: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) post_line_start: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) post_line_end: Option<usize>,
}

/// The failure that the report names when some content could not be scanned. Its
/// list of files is always empty, as in the Python report.
#[derive(Serialize)]
pub(super) struct JsonError {
    pub(super) files: [(); 0],
    pub(super) description: String,
}
