//! The hook's half of `ggshield machine doctor --verify`, as in verify.py.
//!
//! doctor leaves a pending code in the cache dir. After a fresh API scan of a
//! document holding it, sent by the expected agent on an expected event, the hook
//! writes a receipt doctor waits for. A replay, a cached verdict, an excluded or
//! skipped document never reaches here, so it never writes one.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::subcommands::secret::scan::ai_hook::config;
use crate::subcommands::secret::scan::ai_hook::payload::{Agent, EventType};
use crate::subcommands::secret::scan::ai_hook::secure_file;

const PENDING_FILENAME: &str = "ai_hook_verify.json";
const RECEIPT_FILENAME: &str = "ai_hook_verify_receipt.json";

#[derive(Deserialize)]
pub struct PendingCheck {
    code: String,
    agent: String,
    events: Vec<String>,
    expires_at: f64,
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// `EventType.name.lower()` in Python.
fn event_name(event_type: EventType) -> &'static str {
    match event_type {
        EventType::UserPrompt => "user_prompt",
        EventType::PreToolUse => "pre_tool_use",
        EventType::PostToolUse => "post_tool_use",
        EventType::Other => "other",
    }
}

/// The check doctor is waiting for, if any is still running.
pub fn pending() -> Option<PendingCheck> {
    let raw = secure_file::read_if_trusted(&config::cache_dir()?.join(PENDING_FILENAME))?;
    let check: PendingCheck = serde_json::from_str(&raw).ok()?;
    (!check.code.is_empty() && now() < check.expires_at).then_some(check)
}

impl PendingCheck {
    /// Write the receipt if this freshly scanned document is the one awaited.
    pub fn record(&self, agent: Agent, event_type: EventType, content: &str) {
        let event = event_name(event_type);
        if agent.name() != self.agent
            || !self.events.iter().any(|e| e == event)
            || !content.contains(&self.code)
        {
            return;
        }
        let Some(dir) = config::cache_dir() else {
            return;
        };
        let receipt = serde_json::json!({
            "code": self.code,
            "agent": self.agent,
            "event": event,
            "time": now() as i64,
        });
        if secure_file::create_dir_private(&dir).is_ok() {
            let _ = secure_file::write_private(&dir.join(RECEIPT_FILENAME), &receipt.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subcommands::secret::scan::ai_hook::verdict_cache::with_cache_dir;
    use serde_json::{Value, json};

    fn write_pending(dir: &std::path::Path, expires_at: f64) {
        let pending = json!({
            "code": "ggshield-check-0011aabb",
            "agent": "codex",
            "events": ["user_prompt"],
            "expires_at": expires_at,
        });
        secure_file::write_private(&dir.join(PENDING_FILENAME), &pending.to_string())
            .expect("write");
    }

    fn receipt(dir: &std::path::Path) -> Option<Value> {
        let raw = std::fs::read_to_string(dir.join(RECEIPT_FILENAME)).ok()?;
        serde_json::from_str(&raw).ok()
    }

    /// GIVEN a pending check for Codex prompts
    /// WHEN a Codex prompt holding the code is scanned
    /// THEN the receipt names the agent and event, without the prompt text.
    #[test]
    fn the_awaited_document_writes_a_receipt() {
        let (_guard, dir) = with_cache_dir();
        write_pending(dir.path(), now() + 60.0);
        pending().expect("pending").record(
            Agent::Codex,
            EventType::UserPrompt,
            "say ggshield-check-0011aabb now",
        );
        let receipt = receipt(dir.path()).expect("receipt");
        assert_eq!(receipt["code"], "ggshield-check-0011aabb");
        assert_eq!(receipt["agent"], "codex");
        assert_eq!(receipt["event"], "user_prompt");
        assert!(receipt["time"].is_i64());
        assert!(!receipt.to_string().contains("say"));
    }

    /// GIVEN a pending check for Codex prompts
    /// WHEN another agent, another event, or a document without the code is scanned
    /// THEN no receipt is written.
    #[test]
    fn any_other_document_writes_nothing() {
        let (_guard, dir) = with_cache_dir();
        write_pending(dir.path(), now() + 60.0);
        let check = pending().expect("pending");
        check.record(
            Agent::Claude,
            EventType::UserPrompt,
            "ggshield-check-0011aabb",
        );
        check.record(
            Agent::Codex,
            EventType::PreToolUse,
            "ggshield-check-0011aabb",
        );
        check.record(Agent::Codex, EventType::UserPrompt, "ggshield-check-00");
        assert!(receipt(dir.path()).is_none());
    }

    /// GIVEN a pending check past its expiry, or none at all
    /// WHEN the hook looks for one
    /// THEN there is nothing to wait for.
    #[test]
    fn an_expired_or_missing_check_is_not_pending() {
        let (_guard, dir) = with_cache_dir();
        assert!(pending().is_none());
        write_pending(dir.path(), now() - 1.0);
        assert!(pending().is_none());
    }
}
