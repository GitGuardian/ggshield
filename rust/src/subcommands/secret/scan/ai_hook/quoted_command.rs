//! The Bash command the leak notification quotes. PostToolUse scans only the
//! output, so the command rides in the same request to have its own matches
//! censored in the notification.

use super::api::Document;
use super::hash::sha256_hex;
use super::output::can_redact_tool_output;
use super::payload::{EventType, Payload, Tool};

/// The Bash command of the event, empty when it carries none.
pub fn command(payload: &Payload) -> &str {
    payload
        .raw
        .get("tool_input")
        .and_then(|i| i.get("command"))
        .and_then(|c| c.as_str())
        .unwrap_or_default()
}

/// The command as a document scanned only for its matches, when a leak
/// notification for this event would quote it.
pub fn document(payload: &Payload) -> Option<Document> {
    let command = command(payload);
    let quoted = payload.event_type == EventType::PostToolUse
        && payload.tool == Some(Tool::Bash)
        && !can_redact_tool_output(payload)
        && !command.is_empty();
    quoted.then(|| Document {
        content: command.to_string(),
        filename: sha256_hex(command),
    })
}
