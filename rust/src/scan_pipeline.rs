//! Scans content for secrets.
//!
//! A command passes a scanner, an input and output handlers to `Pipeline::run`. The
//! input yields scannables, the scanner turns them into events, and the pipeline
//! passes each event to the output handler. `output_handlers` returns the usual
//! handlers: the one that shows progress, the one that updates `.cache_ggshield` and
//! the one that writes the report in the format of the config.

#![allow(dead_code, reason = "some items have no user until more commands scan")]

mod binary_extensions;
mod config;
mod exclusions;
mod output_handler;
mod pipeline;
mod scan_cache;
mod scan_input;
mod scannable;
mod scanner;
mod secret;

pub use binary_extensions::has_binary_extension;
pub use config::{
    AiHookFailurePolicy, DEFAULT_IGNORED_PATHS, IgnoredMatch, OutputFormat, SecretScanConfig,
};
pub use exclusions::Exclusions;
pub use output_handler::{OutputHandler, output_handlers};
pub use pipeline::{Pipeline, Summary};
pub use scan_cache::{CacheKey, ScanCache};
pub use scan_input::{InputItem, ScanInput};
pub use scannable::{ContentKind, Document, Origin, ReportScan, Scannable, SkipReason, Skipped};
pub use scanner::{ApiScanner, ScanEvent, ScanLimits, Scanned, Scanner, ScannerInfo};
pub use secret::{
    ExtendedMatch, IgnoreKind, IgnoreReason, MatchSpan, PatchLineNumbers, Secret, Vault,
    censor_string, patch_line_numbers,
};
