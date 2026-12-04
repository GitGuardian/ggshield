mod progress;

pub use progress::ProgressOutputHandler;

use crate::error::Error;
use crate::scan_pipeline::{ScanEvent, Summary};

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
