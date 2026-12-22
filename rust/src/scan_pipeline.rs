//! Scans content for secrets.
//!
//! A command passes a scanner, an input and output handlers to `Pipeline::run`. The
//! input yields scannables, the scanner turns them into events, and the pipeline
//! passes each event to the output handler. `output_handlers` returns the usual
//! handlers: the one that shows progress, the one that updates `.cache_ggshield` and
//! the one that writes the report in the format of the config.
//! `read_only_output_handlers` returns them for a scan that does not write
//! `.cache_ggshield`. `gitlab_webui_output_handlers` returns them with the report
//! for the web UI of GitLab in place of the report in the output format.

#![allow(dead_code, reason = "some items have no user until more commands scan")]

mod config;
mod decode;
mod exclusions;
mod files;
mod output_handler;
mod pipeline;
mod scan_cache;
mod scan_input;
mod scannable;
mod scanner;
mod secret;

pub use config::{
    AiHookFailurePolicy, DEFAULT_IGNORED_PATHS, IgnoredMatch, IgnoredMatchEntry, OutputFormat,
    SecretScanConfig,
};
pub use decode::decode;
pub use exclusions::Exclusions;
pub use files::{Files, ListFilesMode, is_binary};
pub use output_handler::{
    LastFoundSecrets, OutputHandler, add_earlier_file_to_gitignore, gitlab_webui_output_handlers,
    output_handlers, output_handlers_in, read_only_output_handlers,
};
pub use pipeline::{Pipeline, Summary};
pub use scan_cache::ScanCache;
pub use scan_input::{InputItem, Layer, ScanInput, SubScan};
pub use scannable::{
    ContentKind, Document, FileSection, Origin, ReportScan, Scannable, SkipReason, Skipped,
    check_encoded_size,
};
pub use scanner::{ApiScanner, ScanEvent, ScanLimits, Scanned, Scanner, ScannerInfo};
pub use secret::{
    ExtendedMatch, IgnoreKind, IgnoreReason, MatchSpan, PatchLineNumbers, Secret, Vault,
    censor_string, patch_line_numbers,
};
