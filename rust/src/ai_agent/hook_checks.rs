//! What `machine doctor` and the AI hook exchange when doctor checks that the
//! hook runs. The Python ggshield uses the same names and fields.
//!
//! `--probe` runs the hook with `PROBE_ENV_VAR` set to an id, and the hook
//! reports each step it reaches on stderr, as one line that starts with
//! `PROBE_REPORT_PREFIX` followed by a JSON object. `--verify` writes a
//! `PendingCheck` to `PENDING_CHECK_FILENAME` in the cache directory, and the
//! hook writes a `VerifyReceipt` to `RECEIPT_FILENAME` once it has scanned the
//! awaited document.

use serde::{Deserialize, Serialize};

/// The environment variable that holds the id of a probe.
pub const PROBE_ENV_VAR: &str = "GGSHIELD_AI_HOOK_PROBE";

/// The start of each line that reports a step of a probe.
pub const PROBE_REPORT_PREFIX: &str = "ggshield-probe:";

/// The file of the pending check, in the cache directory.
pub const PENDING_CHECK_FILENAME: &str = "ai_hook_verify.json";

/// The file of the receipt, in the cache directory.
pub const RECEIPT_FILENAME: &str = "ai_hook_verify_receipt.json";

/// The check that `machine doctor --verify` waits for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingCheck {
    /// The one-time code that the scanned document must hold.
    pub code: String,
    /// The name of the agent that must send the document, such as `codex`.
    pub agent: String,
    /// The events that may carry the document, such as `user_prompt`.
    pub events: Vec<String>,
    /// When the check ends, in seconds since the Unix epoch.
    pub expires_at: f64,
}

/// What the hook writes once it has scanned the document of a pending check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyReceipt {
    /// The code of the pending check.
    pub code: String,
    /// The name of the agent that sent the document.
    pub agent: String,
    /// The event that carried the document.
    pub event: String,
    /// When the document was scanned, in seconds since the Unix epoch.
    pub time: i64,
}
