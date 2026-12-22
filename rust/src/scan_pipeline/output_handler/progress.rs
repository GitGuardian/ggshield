use crate::error::Error;
use crate::scan_pipeline::{
    Layer, Origin, OutputHandler, ReportScan, ScanEvent, SkipReason, SubScan, Summary,
};
use crate::ui::{Progress, Ui};

/// Shows the progress of a scan on stderr: a message for skipped content, a message
/// for each layer, a message for each sub-scan and for scanned content with `-v`, and a
/// progress bar. The bar is removed when the scan ends. With `-v`, the scanned content
/// of a sub-scan is listed under it. A skipped binary file is a warning that names its
/// path. If its extension is the one of a binary format, it is a message shown only with
/// `-v`.
/// A document that GitGuardian rejected is an error, with the reason if
/// GitGuardian gave one.
///
/// A step of the bar is a sub-scan, such as a docset file, for scannables that
/// belong to one, and a scannable otherwise.
pub struct ProgressOutputHandler<'ui> {
    ui: &'ui Ui,
    progress: Progress,
    /// Whether a sub-scan started.
    in_sub_scan: bool,
}

impl<'ui> ProgressOutputHandler<'ui> {
    /// Returns the handler for a scan of `total` steps, or of an unknown number of
    /// them, that shows on `ui`.
    pub fn new(ui: &'ui Ui, total: Option<usize>) -> Self {
        Self {
            ui,
            progress: ui.progress(total),
            in_sub_scan: false,
        }
    }

    /// Advances the bar by one step for the scannable of `origin`, if it belongs
    /// to no sub-scan.
    fn on_scannable(&mut self, origin: &Origin) {
        if origin.scan == ReportScan::Command {
            self.progress.advance(1);
        }
    }

    /// Advances the bar by the step of the previous sub-scan, if there is one,
    /// and prints the new one with `-v`.
    fn on_sub_scan(&mut self, sub_scan: &SubScan) {
        if self.in_sub_scan {
            self.progress.advance(1);
        }
        self.ui.verbose(format_args!("- {}", sub_scan.id));
        self.in_sub_scan = true;
    }
}

impl OutputHandler for ProgressOutputHandler<'_> {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        match event {
            ScanEvent::Started(_) => {}
            ScanEvent::SubScan(sub_scan) => self.on_sub_scan(sub_scan),
            ScanEvent::Layer(Layer {
                id,
                already_scanned: true,
            }) => self
                .ui
                .heading(&format!("Skipping layer {id}: already scanned")),
            ScanEvent::Layer(layer) => self.ui.heading(&format!("Scanning layer {}", layer.id)),
            ScanEvent::Scanned(scanned) => {
                self.on_scannable(&scanned.origin);
                let name = &scanned.origin.name;
                match scanned.origin.scan {
                    ReportScan::Command => self.ui.verbose(format_args!("Scanned {name}")),
                    ReportScan::SubScan(_) => self.ui.verbose(format_args!("  * {name}")),
                }
            }
            ScanEvent::Skipped(skipped) => {
                self.on_scannable(&skipped.origin);
                let message = format_args!(
                    "Skipped {}: {}",
                    skipped.origin.url_or_name(),
                    skipped.reason
                );
                match &skipped.reason {
                    SkipReason::Empty => {}
                    SkipReason::Damaged(_) => self.ui.warning(message),
                    SkipReason::Rejected(reason) => self.ui.error(format_args!(
                        "Scanning failed. Results may be incomplete. {} was not scanned: \
                         {reason}",
                        skipped.origin.name
                    )),
                    SkipReason::Binary { known_format } => {
                        let origin = &skipped.origin;
                        let path = origin.path.as_deref().unwrap_or(&origin.name);
                        let message = format_args!("Not scanning {path}: {}.", skipped.reason);
                        match known_format {
                            true => self.ui.verbose(message),
                            false => self.ui.warning(message),
                        }
                    }
                    _ => self.ui.info(message),
                }
            }
            ScanEvent::Error { files, .. } => {
                for origin in files {
                    self.on_scannable(origin);
                }
            }
        }
        Ok(())
    }

    fn process_scan(self, _summary: &Summary) -> Result<(), Error> {
        Ok(())
    }
}
