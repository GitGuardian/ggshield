//! The model of a secret scan: what is scanned, what a scanner reports and the
//! secrets it finds.

#![allow(dead_code, unused_imports, reason = "no command runs a scan yet")]

mod config;
mod scan_cache;
mod scan_input;
mod scannable;
mod scanner;
mod secret;

pub use config::{IgnoredMatch, OutputFormat, SecretScanConfig};
pub use scan_cache::{CacheKey, ScanCache};
pub use scan_input::{InputItem, ScanInput};
pub use scannable::{Document, Origin, Scannable, SkipReason, Skipped};
pub use scanner::{ScanEvent, ScanLimits, Scanned, Scanner, ScannerInfo};
pub use secret::{
    ExtendedMatch, IgnoreKind, IgnoreReason, MatchSpan, Secret, Vault, censor_string,
};
