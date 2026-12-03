//! Scans content for secrets.
//!
//! A command passes a scanner, its secret scan config, an input and an output
//! handler to `Pipeline::run`. The input yields scannables, the scanner turns them
//! into events, and the pipeline passes each event to the output handler.

#![allow(dead_code, unused_imports, reason = "no command runs a scan yet")]

mod config;
mod output_handler;
mod pipeline;
mod scan_cache;
mod scan_input;
mod scannable;
mod scanner;
mod secret;

pub use config::{IgnoredMatch, OutputFormat, SecretScanConfig};
pub use output_handler::{OutputHandler, ProgressOutputHandler};
pub use pipeline::{Pipeline, Summary};
pub use scan_cache::{CacheKey, ScanCache};
pub use scan_input::{InputItem, ScanInput};
pub use scannable::{Document, Origin, Scannable, SkipReason, Skipped};
pub use scanner::{ApiScanner, ScanEvent, ScanLimits, Scanned, Scanner, ScannerInfo};
pub use secret::{
    ExtendedMatch, IgnoreKind, IgnoreReason, MatchSpan, Secret, Vault, censor_string,
};
