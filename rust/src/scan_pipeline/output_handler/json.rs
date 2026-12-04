mod model;

use indexmap::IndexMap;
use model::{
    JsonError, JsonIgnoreReason, JsonIncident, JsonOccurrence, JsonPosition, JsonReport,
    JsonResult, JsonScan, JsonVault,
};
use uuid::Uuid;

use crate::error::{Cause, Error};
use crate::output::Output;
use crate::scan_pipeline::output_handler::group_by_ignore_sha;
use crate::scan_pipeline::{
    OutputHandler, ReportScan, ScanEvent, Scanned, Secret, SecretScanConfig, Summary, censor_string,
};

/// The mode of a scanned document that is not part of a patch.
const FILE_MODE: &str = "FILE";

/// Writes a JSON report for programs, in the format of ggshield's JSON output.
pub struct JsonOutputHandler {
    output: Output,
    show_secrets: bool,
    command_id: Uuid,
    scan_type: &'static str,
    /// The results of each scan of the report, in the order of its first scannable.
    results: IndexMap<ReportScan, Vec<JsonResult>>,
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
            results: IndexMap::new(),
            secrets_engine_version: None,
        }
    }

    /// Adds the result of `scanned` to the results of its scan.
    fn on_scanned(&mut self, scanned: &Scanned) {
        let result = self.result(scanned);
        self.results
            .entry(scanned.origin.scan.clone())
            .or_default()
            .push(result);
    }

    /// Returns the result of `scanned`, with one incident per ignore hash.
    fn result(&self, scanned: &Scanned) -> JsonResult {
        let incidents: Vec<JsonIncident> = group_by_ignore_sha(&scanned.secrets)
            .into_iter()
            .map(|(ignore_sha, secrets)| self.incident(ignore_sha, &secrets))
            .collect();
        let origin = &scanned.origin;
        JsonResult {
            filename: origin.path.clone().unwrap_or_else(|| origin.name.clone()),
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
                position: found.span.map(|span| JsonPosition {
                    line_start: span.line_start + 1,
                    line_end: span.line_end + 1,
                    index_start: span.column_start,
                    index_end: span.column_end,
                }),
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
            validity: first.validity.clone(),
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
            ScanEvent::Skipped(_) | ScanEvent::Error { .. } => {}
        }
        Ok(())
    }

    /// Writes the report. If some content could not be scanned, the report names one
    /// failure: the first that is not a server outage, else the last.
    fn process_scan(self, summary: &Summary) -> Result<(), Error> {
        let mut command_results: &[JsonResult] = &[];
        let mut scans = Vec::new();
        for (scan, results) in &self.results {
            match scan {
                ReportScan::Command => command_results = results,
                ReportScan::SubScan(id) => {
                    scans.push(JsonScan::new(id.clone(), self.scan_type, results))
                }
            }
        }
        let mut scan = JsonScan::new(self.command_id.to_string(), self.scan_type, command_results);
        if command_results.is_empty() {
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
        let failure = summary
            .errors
            .iter()
            .find(|error| !matches!(error.cause(), Cause::ServerUnavailable(_)))
            .or(summary.errors.last());
        let errors: Vec<JsonError> = failure
            .map(|error| JsonError {
                files: [],
                description: format!("Some files were not scanned: {error}"),
            })
            .into_iter()
            .collect();
        scan.errors = &errors;
        let report = JsonReport {
            scan,
            secrets_engine_version: self.secrets_engine_version.as_deref(),
        };
        self.output.json(&report)
    }
}

#[cfg(test)]
mod tests {
    use std::fs::read_to_string;

    use serde_json::{Value, json};
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::subcommands::secret::scan::ai_hook::ApiError;
    use crate::utils::test_utils::status_error;

    fn server_outage() -> Error {
        Cause::ServerUnavailable(ApiError::Status {
            status: 503,
            detail: None,
        })
        .into()
    }

    fn rejected_request() -> Error {
        Cause::ApiClient(status_error(400, "rejected")).into()
    }

    /// GIVEN content that could not be scanned for one or two reasons
    /// WHEN the JSON report is written
    /// THEN it names one failure, the first that is not a server outage, with no
    /// files.
    #[parameterized(
        outage_then_rejection = { vec![server_outage(), rejected_request()], 1 },
        rejection_then_outage = { vec![rejected_request(), server_outage()], 0 },
        outages_only = { vec![server_outage(), server_outage()], 1 },
    )]
    fn the_report_names_one_failure(errors: Vec<Error>, reported: usize) {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("report.json");
        let handler = JsonOutputHandler {
            output: Output::new(Some(path.clone())),
            show_secrets: false,
            command_id: Uuid::nil(),
            scan_type: "path_scan",
            results: IndexMap::new(),
            secrets_engine_version: None,
        };
        let description = format!("Some files were not scanned: {}", errors[reported]);

        handler
            .process_scan(&Summary {
                errors,
                ..Summary::default()
            })
            .expect("report");

        let report: Value =
            serde_json::from_str(&read_to_string(path).expect("read")).expect("JSON");
        assert_eq!(
            report["errors"],
            json!([{ "files": [], "description": description }])
        );
    }
}
