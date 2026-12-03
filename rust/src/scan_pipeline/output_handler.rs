mod json;
mod last_found_secrets;
mod progress;
mod sarif;
mod text;

use json::JsonOutputHandler;
use last_found_secrets::LastFoundSecretsOutputHandler;
use progress::ProgressOutputHandler;
use sarif::SarifOutputHandler;
use text::TextOutputHandler;
use uuid::Uuid;

use crate::error::Error;
use crate::scan_pipeline::{OutputFormat, ScanEvent, ScanInput, Secret, SecretScanConfig, Summary};
use crate::ui::Ui;

/// Reports the events of a scan and its outcome.
pub trait OutputHandler {
    /// Handles one event while the scan runs.
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error>;

    /// Finishes the report of a scan that ended.
    fn process_scan(self, summary: &Summary) -> Result<(), Error>;
}

/// A pair of handlers is a handler. Each event goes to the first and then to the
/// second, and they finish in that order.
impl<First: OutputHandler, Second: OutputHandler> OutputHandler for (First, Second) {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        self.0.on_event(event)?;
        self.1.on_event(event)
    }

    fn process_scan(self, summary: &Summary) -> Result<(), Error> {
        self.0.process_scan(summary)?;
        self.1.process_scan(summary)
    }
}

/// Writes the report of a scan in one of the output formats.
pub enum ReportOutputHandler {
    Text(TextOutputHandler),
    Json(JsonOutputHandler),
    Sarif(SarifOutputHandler),
}

impl OutputHandler for ReportOutputHandler {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        match self {
            Self::Text(handler) => handler.on_event(event),
            Self::Json(handler) => handler.on_event(event),
            Self::Sarif(handler) => handler.on_event(event),
        }
    }

    fn process_scan(self, summary: &Summary) -> Result<(), Error> {
        match self {
            Self::Text(handler) => handler.process_scan(summary),
            Self::Json(handler) => handler.process_scan(summary),
            Self::Sarif(handler) => handler.process_scan(summary),
        }
    }
}

/// Returns the output handlers of a scan of `input` by the command `command_id`:
/// the one that shows progress on `ui`, the one that updates `.cache_ggshield`, and
/// the one that writes the report in the output format of `secret_config`. They
/// finish in this order, so the progress bar is removed before the report is
/// written.
pub fn output_handlers<'ui, I: ScanInput>(
    secret_config: &SecretScanConfig,
    command_id: Uuid,
    input: &I,
    ui: &'ui Ui,
) -> (
    ProgressOutputHandler<'ui>,
    (LastFoundSecretsOutputHandler, ReportOutputHandler),
) {
    let report_handler = match secret_config.output_format {
        OutputFormat::Text => ReportOutputHandler::Text(TextOutputHandler::new(secret_config)),
        OutputFormat::Json => ReportOutputHandler::Json(JsonOutputHandler::new(
            secret_config,
            command_id,
            I::SCAN_TYPE,
        )),
        OutputFormat::Sarif => ReportOutputHandler::Sarif(SarifOutputHandler::new(secret_config)),
    };
    let progress_handler = ProgressOutputHandler::new(ui, input.total());
    let last_found_secrets_handler = LastFoundSecretsOutputHandler::default();
    (
        progress_handler,
        (last_found_secrets_handler, report_handler),
    )
}

/// Returns `secrets` grouped by ignore hash, in the order of their first secret.
fn group_by_ignore_sha(secrets: &[Secret]) -> Vec<(String, Vec<&Secret>)> {
    let mut groups: Vec<(String, Vec<&Secret>)> = Vec::new();
    for secret in secrets {
        let ignore_sha = secret.ignore_sha();
        match groups.iter_mut().find(|(sha, _)| *sha == ignore_sha) {
            Some((_, group)) => group.push(secret),
            None => groups.push((ignore_sha, vec![secret])),
        }
    }
    groups
}
