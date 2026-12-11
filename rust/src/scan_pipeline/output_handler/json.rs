mod model;

use std::collections::HashMap;

use indexmap::IndexMap;
use model::{
    JsonCommitInfo, JsonError, JsonIgnoreReason, JsonIncident, JsonOccurrence, JsonPosition,
    JsonReport, JsonResult, JsonScan, JsonVault,
};
use uuid::Uuid;

use crate::error::Error;
use crate::git::{Author, FileMode};
use crate::output::Output;
use crate::scan_pipeline::output_handler::group_by_ignore_sha;
use crate::scan_pipeline::{
    ExtendedMatch, OutputHandler, ReportScan, ScanEvent, Scanned, Secret, SecretScanConfig,
    Summary, censor_string,
};

/// The type of the scan of a commit.
const COMMIT_SCAN_TYPE: &str = "commit";

/// Writes a JSON report for programs, in the format of ggshield's JSON output.
pub struct JsonOutputHandler {
    output: Output,
    show_secrets: bool,
    command_id: Uuid,
    scan_type: &'static str,
    /// The results of each scan of the report, in the order of its first scannable,
    /// or of its start for a commit.
    results: IndexMap<ReportScan, Vec<JsonResult>>,
    /// The author of each sub-scan of a commit, by id.
    commit_authors: HashMap<String, Author>,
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
            commit_authors: HashMap::new(),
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
            mode: mode_name(origin.mode),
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
                position: position(found),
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
            // A commit is listed even without results, as in the Python ggshield.
            ScanEvent::SubScan(sub_scan) => {
                if let Some(author) = &sub_scan.author {
                    self.results
                        .entry(ReportScan::SubScan(sub_scan.id.clone()))
                        .or_default();
                    self.commit_authors
                        .insert(sub_scan.id.clone(), author.clone());
                }
            }
            ScanEvent::Scanned(scanned) => self.on_scanned(scanned),
            ScanEvent::Error { files, .. } => {
                for origin in files {
                    self.results.entry(origin.scan.clone()).or_default();
                }
            }
            ScanEvent::Skipped(_) => {}
        }
        Ok(())
    }

    /// Writes the report. Each scan with content that could not be scanned names one
    /// failure, as `Summary::reported_failures` chooses it.
    fn process_scan(self, summary: &Summary) -> Result<(), Error> {
        let errors: IndexMap<&ReportScan, [JsonError; 1]> = summary
            .reported_failures()
            .into_iter()
            .map(|(scan, description)| {
                (
                    scan,
                    [JsonError {
                        files: [],
                        description,
                    }],
                )
            })
            .collect();
        let errors_of = |scan: &ReportScan| errors.get(scan).map_or(&[][..], |errors| &errors[..]);
        let mut command_results: &[JsonResult] = &[];
        let mut scans = Vec::new();
        for (scan, results) in &self.results {
            match scan {
                ReportScan::Command => command_results = results,
                ReportScan::SubScan(id) => {
                    let author = self.commit_authors.get(id);
                    let scan_type = match author {
                        Some(_) => COMMIT_SCAN_TYPE,
                        None => self.scan_type,
                    };
                    let mut sub_scan = JsonScan::new(id.clone(), scan_type, results);
                    if author.is_some() && results.is_empty() {
                        sub_scan.results = None;
                    }
                    sub_scan.errors = errors_of(scan);
                    sub_scan.extra_info = author.map(|author| JsonCommitInfo {
                        author: &author.name,
                        email: &author.email,
                        date: &author.date,
                    });
                    scans.push(sub_scan);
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
        scan.errors = errors_of(&ReportScan::Command);
        let report = JsonReport {
            scan,
            secrets_engine_version: self.secrets_engine_version.as_deref(),
        };
        self.output.json(&report)
    }
}

/// Returns the position of `found` in the report, if it is known.
fn position(found: &ExtendedMatch) -> Option<JsonPosition> {
    let span = found.span?;
    let mut position = JsonPosition {
        line_start: span.line_start + 1,
        line_end: span.line_end + 1,
        index_start: span.column_start,
        index_end: span.column_end,
        pre_line_start: None,
        pre_line_end: None,
        post_line_start: None,
        post_line_end: None,
    };
    let (Some(start), Some(end)) = (found.first_line_numbers(), found.last_line_numbers()) else {
        return Some(position);
    };
    if let Some(line_start) = start.pre_index.or(start.post_index) {
        position.line_start = line_start;
    }
    if let Some(line_end) = end.pre_index.or(end.post_index) {
        position.line_end = line_end;
    }
    position.pre_line_start = start.pre_index;
    position.pre_line_end = end.pre_index;
    position.post_line_start = start.post_index;
    position.post_line_end = end.post_index;
    Some(position)
}

/// Returns the name of the mode of a document in the report: what a commit did to
/// the file, or `FILE` for a document that is not part of a commit.
fn mode_name(mode: Option<FileMode>) -> &'static str {
    match mode {
        None => "FILE",
        Some(FileMode::New) => "NEW",
        Some(FileMode::Modify) => "MODIFY",
        Some(FileMode::Delete) => "DELETE",
        Some(FileMode::Rename) => "RENAME",
        Some(FileMode::Unmerged) => "UNMERGED",
    }
}

#[cfg(test)]
mod tests {
    use std::fs::read_to_string;

    use serde_json::{Value, json};
    use tempfile::tempdir;

    use super::*;
    use crate::error::Cause;
    use crate::scan_pipeline::PatchLineNumbers;
    use crate::scan_pipeline::pipeline::ScanFailure;
    use crate::utils::test_utils::status_error;

    /// GIVEN a match in a patch from a context line to an added line
    /// WHEN its position in the report is computed
    /// THEN each line number is taken from its own line, and the line before the
    /// change has no number after the match.
    #[test]
    fn a_match_from_a_context_line_to_an_added_line() {
        let lines = ["context", "added"];
        let found = ExtendedMatch::new(
            "type".to_string(),
            "value".to_string(),
            &lines,
            Some((2, 10)),
        )
        .with_patch_line_numbers(&[
            PatchLineNumbers {
                pre_index: Some(5),
                post_index: Some(5),
            },
            PatchLineNumbers {
                pre_index: None,
                post_index: Some(6),
            },
        ]);

        let position = position(&found).expect("position");

        assert_eq!(
            (
                position.line_start,
                position.line_end,
                position.pre_line_start,
                position.pre_line_end,
                position.post_line_start,
                position.post_line_end,
            ),
            (5, 6, Some(5), None, Some(5), Some(6))
        );
    }

    /// GIVEN a scan with a failure in a sub-scan and another in the command scan
    /// WHEN the JSON report is written
    /// THEN each failure is in the errors of its own scan, with no files.
    #[test]
    fn each_failure_is_in_its_scan() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("report.json");
        let sub_scan = ReportScan::SubScan("a.jsonl".to_string());
        let handler = JsonOutputHandler {
            output: Output::new(Some(path.clone())),
            show_secrets: false,
            command_id: Uuid::nil(),
            scan_type: "docset",
            results: IndexMap::from([(sub_scan.clone(), Vec::new())]),
            commit_authors: HashMap::new(),
            secrets_engine_version: None,
        };
        let failure = |scan: &ReportScan, detail: &str| ScanFailure {
            scans: vec![scan.clone()],
            error: Cause::ApiClient(status_error(400, detail)).into(),
        };

        handler
            .process_scan(&Summary {
                errors: vec![
                    failure(&sub_scan, "in the file"),
                    failure(&ReportScan::Command, "in the command"),
                ],
                ..Summary::default()
            })
            .expect("report");

        let report: Value =
            serde_json::from_str(&read_to_string(path).expect("read")).expect("JSON");
        let description = |error: Error| format!("Some files were not scanned: {error}");
        assert_eq!(
            report["scans"][0]["errors"],
            json!([{ "files": [], "description": description(failure(&sub_scan, "in the file").error) }])
        );
        assert_eq!(
            report["errors"],
            json!([{ "files": [], "description": description(failure(&ReportScan::Command, "in the command").error) }])
        );
    }
}
