use std::path::PathBuf;

use gitguardian_api::models::secret_incident::SecretIncident;
use gitguardian_api::models::validity::Validity;
use serde::Serialize;
use uuid::Uuid;

use crate::error::Error;
use crate::output::Output;
use crate::scan_pipeline::output_handler::group_by_ignore_sha;
use crate::scan_pipeline::{
    IgnoreKind, Origin, OutputHandler, ScanEvent, Scanned, Secret, SecretScanConfig, Summary,
    censor_string,
};

/// The mode of a scanned document that is not part of a patch.
const FILE_MODE: &str = "FILE";

/// Writes a JSON report for programs, in the format of ggshield's JSON output.
pub struct JsonOutputHandler {
    output: Output,
    show_secrets: bool,
    command_id: Uuid,
    scan_type: &'static str,
    /// The results of the scanned documents that belong to no docset.
    results: Vec<JsonResult>,
    /// The results of the scanned documents of each docset, in the order of the
    /// first document of each.
    docsets: Vec<(PathBuf, Vec<JsonResult>)>,
    /// The requests that failed.
    errors: Vec<JsonError>,
    /// The version of the secrets engine, if the scanner reported it.
    secrets_engine_version: Option<String>,
}

impl JsonOutputHandler {
    /// Returns the handler of the output destination of `secret_config`, for a scan
    /// of type `scan_type` by the command `command_id`.
    pub fn new(
        secret_config: &SecretScanConfig,
        command_id: Uuid,
        scan_type: &'static str,
    ) -> Self {
        Self {
            output: Output::new(secret_config.output.clone()),
            show_secrets: secret_config.show_secrets,
            command_id,
            scan_type,
            results: Vec::new(),
            docsets: Vec::new(),
            errors: Vec::new(),
            secrets_engine_version: None,
        }
    }

    /// Adds the result of `scanned` to the results of its docset, or to the other
    /// results.
    fn on_scanned(&mut self, scanned: &Scanned) {
        let result = self.result(scanned);
        let Origin::Document { docset, .. } = &scanned.origin else {
            self.results.push(result);
            return;
        };
        match self.docsets.iter_mut().find(|(path, _)| path == docset) {
            Some((_, results)) => results.push(result),
            None => self.docsets.push((docset.clone(), vec![result])),
        }
    }

    /// Returns the result of `scanned`, with one incident per ignore hash.
    fn result(&self, scanned: &Scanned) -> JsonResult {
        let incidents: Vec<JsonIncident> = group_by_ignore_sha(&scanned.secrets)
            .into_iter()
            .map(|(ignore_sha, secrets)| self.incident(ignore_sha, &secrets))
            .collect();
        JsonResult {
            filename: scanned.origin.filename(),
            mode: FILE_MODE,
            total_incidents: incidents.len(),
            total_occurrences: incidents
                .iter()
                .map(|incident| incident.total_occurrences)
                .sum(),
            incidents,
        }
    }

    /// Returns the incident of `secrets`, which share `ignore_sha`.
    fn incident(&self, ignore_sha: String, secrets: &[&Secret]) -> JsonIncident {
        let first = secrets[0];
        let occurrences = secrets
            .iter()
            .flat_map(|secret| &secret.matches)
            .map(|found| JsonOccurrence {
                value: if self.show_secrets {
                    found.value.clone()
                } else {
                    censor_string(&found.value)
                },
                match_type: found.match_type.clone(),
                line_start: found.span.map(|span| span.line_start + 1),
                line_end: found.span.map(|span| span.line_end + 1),
                index_start: found.span.map(|span| span.column_start),
                index_end: found.span.map(|span| span.column_end),
            })
            .collect();
        let incident_url = if first.known_secret {
            first.incident_url.clone().unwrap_or_default()
        } else {
            String::new()
        };
        JsonIncident {
            policy: first.policy.clone(),
            occurrences,
            detector: first.detector_display_name.clone(),
            detector_documentation: first.documentation_url.clone(),
            validity: first
                .validity
                .as_ref()
                .map(|validity| validity_name(validity).to_string()),
            ignore_sha,
            total_occurrences: secrets.len(),
            incident_url,
            incident_details: first
                .incident_details
                .clone()
                .filter(|_| first.known_secret),
            known_secret: first.known_secret,
            ignore_reason: first.ignore_reason.as_ref().map(|reason| JsonIgnoreReason {
                kind: reason.kind,
                detail: reason.detail.clone(),
            }),
            secret_vaulted: first.vault.is_some(),
            vault: first
                .vault
                .as_ref()
                .filter(|vault| vault.path.is_some())
                .map(|vault| JsonVault {
                    vault_type: vault.vault_type.clone(),
                    vault_name: vault.name.clone(),
                    vault_path: vault.path.clone(),
                    vault_path_count: vault.path_count,
                }),
        }
    }
}

impl OutputHandler for JsonOutputHandler {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        match event {
            ScanEvent::Started(info) => {
                self.secrets_engine_version = info.secrets_engine_version.clone();
            }
            ScanEvent::Scanned(scanned) => self.on_scanned(scanned),
            ScanEvent::Error { files, error } => self.errors.push(JsonError {
                files: files
                    .iter()
                    .map(|origin| JsonFile {
                        filename: origin.filename(),
                        mode: FILE_MODE,
                    })
                    .collect(),
                description: error.to_string(),
            }),
            ScanEvent::Skipped(_) => {}
        }
        Ok(())
    }

    fn process_scan(self, _summary: &Summary) -> Result<(), Error> {
        let scans: Vec<JsonScan> = self
            .docsets
            .iter()
            .map(|(path, results)| {
                JsonScan::new(path.display().to_string(), self.scan_type, results)
            })
            .collect();
        let mut scan = JsonScan::new(self.command_id.to_string(), self.scan_type, &self.results);
        if self.results.is_empty() {
            scan.results = None;
        }
        scan.total_incidents += scans
            .iter()
            .map(|inner| inner.total_incidents)
            .sum::<usize>();
        scan.total_occurrences += scans
            .iter()
            .map(|inner| inner.total_occurrences)
            .sum::<usize>();
        scan.scans = scans;
        scan.errors = &self.errors;
        let report = JsonReport {
            scan,
            secrets_engine_version: self.secrets_engine_version.as_deref(),
        };
        self.output.json(&report)
    }
}

/// Returns the name of `validity` in the API.
fn validity_name(validity: &Validity) -> &str {
    match validity {
        Validity::Valid => "valid",
        Validity::Invalid => "invalid",
        Validity::Unknown => "unknown",
        Validity::FailedToCheck => "failed_to_check",
        Validity::NoChecker => "no_checker",
        Validity::Other(name) => name,
        _ => "unknown",
    }
}

/// The report of a whole scan.
#[derive(Serialize)]
struct JsonReport<'a> {
    #[serde(flatten)]
    scan: JsonScan<'a>,
    secrets_engine_version: Option<&'a str>,
}

/// A scan, with its results and the scans it contains.
#[derive(Serialize)]
struct JsonScan<'a> {
    id: String,
    #[serde(rename = "type")]
    scan_type: &'static str,
    #[serde(
        rename = "entities_with_incidents",
        skip_serializing_if = "Option::is_none"
    )]
    results: Option<&'a [JsonResult]>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    errors: &'a [JsonError],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scans: Vec<JsonScan<'a>>,
    total_incidents: usize,
    total_occurrences: usize,
}

impl<'a> JsonScan<'a> {
    /// Returns the scan `id` of type `scan_type` with `results`.
    fn new(id: String, scan_type: &'static str, results: &'a [JsonResult]) -> Self {
        Self {
            id,
            scan_type,
            total_incidents: results.iter().map(|result| result.total_incidents).sum(),
            total_occurrences: results.iter().map(|result| result.total_occurrences).sum(),
            results: Some(results),
            errors: &[],
            scans: Vec::new(),
        }
    }
}

/// The incidents found in one scanned document.
#[derive(Serialize)]
struct JsonResult {
    filename: String,
    mode: &'static str,
    incidents: Vec<JsonIncident>,
    total_incidents: usize,
    total_occurrences: usize,
}

/// The secrets of a document that share an ignore hash.
#[derive(Serialize)]
struct JsonIncident {
    policy: String,
    occurrences: Vec<JsonOccurrence>,
    #[serde(rename = "type")]
    detector: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detector_documentation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    validity: Option<String>,
    ignore_sha: String,
    total_occurrences: usize,
    incident_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    incident_details: Option<Box<SecretIncident>>,
    known_secret: bool,
    ignore_reason: Option<JsonIgnoreReason>,
    secret_vaulted: bool,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    vault: Option<JsonVault>,
}

/// Why a secret does not fail the scan.
#[derive(Serialize)]
struct JsonIgnoreReason {
    kind: IgnoreKind,
    detail: Option<String>,
}

/// Where a vault stores a secret.
#[derive(Serialize)]
struct JsonVault {
    vault_type: Option<String>,
    vault_name: Option<String>,
    vault_path: Option<String>,
    vault_path_count: Option<u32>,
}

/// One match of a secret, with 1-based lines and 0-based columns.
#[derive(Serialize)]
struct JsonOccurrence {
    #[serde(rename = "match")]
    value: String,
    #[serde(rename = "type")]
    match_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    line_start: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line_end: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    index_start: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    index_end: Option<usize>,
}

/// A request that failed, with its documents.
#[derive(Serialize)]
struct JsonError {
    files: Vec<JsonFile>,
    description: String,
}

/// A document of a failed request.
#[derive(Serialize)]
struct JsonFile {
    filename: String,
    mode: &'static str,
}
