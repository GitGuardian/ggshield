use crate::error::Error;
use crate::scan_pipeline::{OutputHandler, ScanEvent, SkipReason, Summary};
use crate::ui::{Progress, Ui};

/// Shows the progress of a scan on stderr: a message for skipped content, a message
/// for scanned content with `-v`, and a progress bar. The bar is removed when the
/// scan ends.
pub struct ProgressOutputHandler<'ui> {
    ui: &'ui Ui,
    progress: Progress,
}

impl<'ui> ProgressOutputHandler<'ui> {
    /// Returns the handler for a scan of `total` scannables, or of an unknown
    /// number of them, that shows on `ui`.
    pub fn new(ui: &'ui Ui, total: Option<usize>) -> Self {
        Self {
            ui,
            progress: ui.progress(total),
        }
    }
}

impl OutputHandler for ProgressOutputHandler<'_> {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        match event {
            ScanEvent::Started(_) => {}
            ScanEvent::Scanned(scanned) => {
                self.ui
                    .verbose(format_args!("Scanned {}", scanned.origin.filename()));
                self.progress.advance(1);
            }
            ScanEvent::Skipped(skipped) => {
                if skipped.reason != SkipReason::Empty {
                    self.ui.info(format_args!(
                        "Skipped {}: {}",
                        skipped.origin.filename(),
                        skipped.reason
                    ));
                }
                self.progress.advance(1);
            }
            ScanEvent::Error { files, .. } => self.progress.advance(files.len()),
        }
        Ok(())
    }

    fn process_scan(self, _summary: &Summary) -> Result<(), Error> {
        Ok(())
    }
}
