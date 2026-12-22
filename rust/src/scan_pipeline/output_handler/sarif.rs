use serde_json::{Value, json};

use crate::error::Error;
use crate::output::{Output, pluralize};
use crate::scan_pipeline::{
    MatchSpan, OutputHandler, ScanEvent, Scanned, Secret, SecretScanConfig, Summary,
};

const SCHEMA_URL: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// Writes a SARIF 2.1.0 report, with one result per secret.
pub struct SarifOutputHandler {
    output: Output,
    /// The SARIF results of the secrets found so far.
    results: Vec<Value>,
    /// The version of the secrets engine, if the scanner reported it.
    secrets_engine_version: Option<String>,
}

impl SarifOutputHandler {
    /// Returns the handler of the output destination of `secret_config`.
    pub fn new(secret_config: &SecretScanConfig) -> Self {
        Self {
            output: Output::new(secret_config.output.clone()),
            results: Vec::new(),
            secrets_engine_version: None,
        }
    }

    /// Adds a result for each secret of `scanned`.
    fn on_scanned(&mut self, scanned: &Scanned) {
        let uri = scanned.origin.url_or_name();
        self.results
            .extend(scanned.secrets.iter().map(|secret| result(&uri, secret)));
    }
}

impl OutputHandler for SarifOutputHandler {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        match event {
            ScanEvent::Started(info) => {
                self.secrets_engine_version = info.secrets_engine_version.clone();
            }
            ScanEvent::Scanned(scanned) => self.on_scanned(scanned),
            ScanEvent::Skipped(_)
            | ScanEvent::Error { .. }
            | ScanEvent::SubScan(_)
            | ScanEvent::Layer(_) => {}
        }
        Ok(())
    }

    fn process_scan(self, _summary: &Summary) -> Result<(), Error> {
        let report = json!({
            "version": "2.1.0",
            "$schema": SCHEMA_URL,
            "runs": [{
                "tool": {
                    "driver": {
                        "organization": "GitGuardian",
                        "name": env!("CARGO_PKG_NAME"),
                        "informationUri": "https://github.com/GitGuardian/ggshield",
                        "version": env!("GGSHIELD_VERSION"),
                    },
                    "extensions": [{
                        "name": "secret",
                        "version": self.secrets_engine_version,
                    }],
                },
                "results": self.results,
            }],
        });
        self.output.json(&report)
    }
}

/// Returns the SARIF result of `secret`, found in the document at `uri`.
fn result(uri: &str, secret: &Secret) -> Value {
    let links: Vec<String> = secret
        .matches
        .iter()
        .enumerate()
        .map(|(id, found)| format!("[{}]({id})", found.match_type))
        .collect();
    let detector = &secret.detector_display_name;
    let text = format!(
        "Secret detected: {detector}.\nMatches: {}",
        links.join(", ")
    );
    let mut markdown = match &secret.documentation_url {
        Some(url) => format!("Secret detected: [{detector}]({url})"),
        None => format!("Secret detected: {detector}"),
    };
    match &secret.vault {
        None => markdown.push_str("\nSecret found in vault: No"),
        Some(vault) => match vault.path_count {
            None => markdown.push_str("\nSecret found in vault: Yes"),
            Some(count) => markdown.push_str(&format!(
                "\nSecret found in vault: Yes ({count} {})\nVault Type: {}\nVault Name: {}\n\
                 Secret Path: {}",
                pluralize(count as usize, "location", "locations"),
                vault.vault_type.as_deref().unwrap_or_default(),
                vault.name.as_deref().unwrap_or_default(),
                vault.path.as_deref().unwrap_or_default(),
            )),
        },
    }
    let items: Vec<String> = links.iter().map(|link| format!("- {link}")).collect();
    markdown.push_str(&format!("\nMatches:\n{}", items.join("\n")));

    let spans: Vec<MatchSpan> = secret
        .matches
        .iter()
        .filter_map(|found| found.span)
        .collect();
    let whole = spans
        .iter()
        .map(|span| (span.line_start, span.column_start))
        .min()
        .zip(
            spans
                .iter()
                .map(|span| (span.line_end, span.column_end))
                .max(),
        )
        .map(
            |((line_start, column_start), (line_end, column_end))| MatchSpan {
                line_start,
                line_end,
                column_start,
                column_end,
            },
        );
    let related: Vec<Value> = secret
        .matches
        .iter()
        .enumerate()
        .map(|(id, found)| {
            json!({
                "id": id,
                "physicalLocation": physical_location(uri, found.span),
                "message": { "text": found.match_type },
            })
        })
        .collect();

    let mut result = json!({
        "ruleId": detector,
        "level": "error",
        "message": { "text": text, "markdown": markdown },
        "locations": [{ "physicalLocation": physical_location(uri, whole) }],
        "relatedLocations": related,
        "partialFingerprints": { "secret/v1": secret.ignore_sha() },
    });
    let url = secret.incident_url.as_deref().filter(|url| !url.is_empty());
    if let (Some(url), Value::Object(fields)) = (url, &mut result) {
        fields.insert("hostedViewerUri".to_string(), json!(url));
        if let Some(details) = secret.incident_details.as_deref() {
            fields.insert(
                "properties".to_string(),
                json!({ "incidentDetails": details }),
            );
        }
    }
    result
}

/// Returns the SARIF physical location of `span` in the document at `uri`, with
/// 1-based lines and columns.
fn physical_location(uri: &str, span: Option<MatchSpan>) -> Value {
    let mut location = json!({ "artifactLocation": { "uri": uri } });
    if let (Some(span), Value::Object(fields)) = (span, &mut location) {
        fields.insert(
            "region".to_string(),
            json!({
                "startLine": span.line_start + 1,
                "startColumn": span.column_start + 1,
                "endLine": span.line_end + 1,
                "endColumn": span.column_end + 1,
            }),
        );
    }
    location
}
