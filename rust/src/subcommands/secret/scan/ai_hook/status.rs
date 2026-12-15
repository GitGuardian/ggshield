//! Each agent's last hook run, kept on this machine for `ggshield machine doctor`.
//!
//! One file per agent, overwritten by every run an agent made: never by a probe
//! or the setup warm-up. It holds names and timestamps, never what was scanned.
//! ggshield/verticals/ai/status.py writes the same file and reads it for doctor.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::subcommands::secret::scan::ai_hook::config;
use crate::subcommands::secret::scan::ai_hook::context;
use crate::subcommands::secret::scan::ai_hook::payload::Agent;
use crate::subcommands::secret::scan::ai_hook::secure_file;

/// Doctor reads a file of any other version as "no data".
const VERSION: u64 = 1;

/// How one run ended.
#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// The API or the clean-verdict cache answered for what the event holds.
    Scanned,
    /// The verdict of the same event, answered by an earlier hook.
    Replayed,
    /// Nothing in the event needed scanning.
    Skipped,
    /// Why the event went unscanned, as the user was told.
    Failed(String),
}

impl Outcome {
    fn name(&self) -> &'static str {
        match self {
            Outcome::Scanned => "scanned",
            Outcome::Replayed => "replayed",
            Outcome::Skipped => "skipped",
            Outcome::Failed(_) => "failed",
        }
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Record this run for the agent that sent `stdin_content`. Best effort: neither
/// a lost write nor a panic here changes the hook's answer.
///
/// Constraint: two hooks of one event can each read the file before the other
/// writes, so the later rename can drop the earlier one's `last_scan`. The next
/// scan restores it; only a lock would rule it out.
pub fn record(stdin_content: &str, outcome: &Outcome) {
    let _ = std::panic::catch_unwind(|| write(stdin_content, outcome));
}

fn write(stdin_content: &str, outcome: &Outcome) {
    let Ok(raw) = serde_json::from_str::<Value>(stdin_content) else {
        return;
    };
    let (Some(agent), Some(dir)) = (Agent::detect(&raw), config::cache_dir()) else {
        return;
    };
    if !context::is_agent_invoked(&raw) {
        return;
    }
    let filename = format!("ai_hook_status_{}.json", agent.name());
    // Keep what this run does not replace: the last scan, and when setup
    // configured the hook.
    let mut status = secure_file::read_if_trusted(&dir.join(&filename))
        .and_then(|previous| serde_json::from_str::<Map<String, Value>>(&previous).ok())
        .filter(|previous| previous.get("version").and_then(Value::as_u64) == Some(VERSION))
        .unwrap_or_default();
    let now = now();
    let event = ["hook_event_name", "hookEventName"]
        .iter()
        .find_map(|key| raw.get(*key).and_then(Value::as_str))
        .unwrap_or_default();
    status.insert("version".into(), VERSION.into());
    status.insert("last_run".into(), now.into());
    status.insert("last_event".into(), event.into());
    status.insert("last_outcome".into(), outcome.name().into());
    match outcome {
        Outcome::Failed(error) => status.insert("last_error".into(), error.as_str().into()),
        _ => status.remove("last_error"),
    };
    if matches!(outcome, Outcome::Scanned) {
        status.insert("last_scan".into(), now.into());
    }
    if secure_file::create_dir_private(&dir).is_err() {
        return;
    }
    // Staged and renamed, as in the debounce: hooks of one event run in parallel.
    let temp = dir.join(format!("{filename}.{}.tmp", std::process::id()));
    if secure_file::write_private(&temp, &Value::Object(status).to_string()).is_err()
        || std::fs::rename(&temp, dir.join(&filename)).is_err()
    {
        let _ = std::fs::remove_file(&temp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subcommands::secret::scan::ai_hook::verdict_cache::with_cache_dir;
    use serde_json::json;

    fn claude_event(session_id: &str) -> String {
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": session_id,
            "transcript_path": "/home/u/.claude/projects/p/x.jsonl",
            "tool_name": "Bash",
            "tool_input": {"command": "echo AKIA-not-stored"},
        })
        .to_string()
    }

    fn read(dir: &std::path::Path) -> Option<Value> {
        let raw = std::fs::read_to_string(dir.join("ai_hook_status_claude-code.json")).ok()?;
        serde_json::from_str(&raw).ok()
    }

    /// GIVEN a scan, then a failure, then a replay
    /// WHEN each is recorded
    /// THEN the file follows the last run, keeps the last scan across the
    /// failure, and holds no part of the event but its name.
    #[test]
    fn the_last_run_is_recorded_and_the_last_scan_kept() {
        let (_guard, dir) = with_cache_dir();
        let event = claude_event("s");
        record(&event, &Outcome::Scanned);
        let scanned = read(dir.path()).expect("status");
        assert_eq!(scanned["version"], 1);
        assert_eq!(scanned["last_event"], "PreToolUse");
        assert_eq!(scanned["last_outcome"], "scanned");
        assert_eq!(scanned["last_scan"], scanned["last_run"]);

        record(&event, &Outcome::Failed("token unreadable".into()));
        let failed = read(dir.path()).expect("status");
        assert_eq!(failed["last_outcome"], "failed");
        assert_eq!(failed["last_error"], "token unreadable");
        assert_eq!(failed["last_scan"], scanned["last_scan"]);

        record(&event, &Outcome::Replayed);
        let replayed = read(dir.path()).expect("status");
        assert_eq!(replayed["last_outcome"], "replayed");
        assert!(replayed.get("last_error").is_none());
        assert!(!replayed.to_string().contains("AKIA"));
    }

    /// GIVEN the setup warm-up, an event no agent sent, and a probe
    /// WHEN they are recorded
    /// THEN no status file is written.
    #[test]
    fn only_runs_an_agent_made_are_recorded() {
        let (_guard, dir) = with_cache_dir();
        record(&claude_event("ggshield-machine-setup"), &Outcome::Scanned);
        record(r#"{"hook_event_name": "PreToolUse"}"#, &Outcome::Scanned);
        record("not json", &Outcome::Scanned);
        // SAFETY: serialised by the cache-dir guard.
        unsafe { std::env::set_var("GGSHIELD_AI_HOOK_PROBE", "probe") };
        record(&claude_event("s"), &Outcome::Scanned);
        unsafe { std::env::remove_var("GGSHIELD_AI_HOOK_PROBE") };
        assert!(read(dir.path()).is_none());
    }

    /// GIVEN a file `machine setup` wrote, and one of an unknown version
    /// WHEN a run is recorded
    /// THEN setup's field is kept, and the unknown file is replaced whole.
    #[test]
    fn setup_fields_are_kept_and_unknown_versions_replaced() {
        let (_guard, dir) = with_cache_dir();
        let path = dir.path().join("ai_hook_status_claude-code.json");
        secure_file::write_private(&path, r#"{"version": 1, "configured_at": 5}"#).expect("w");
        record(&claude_event("s"), &Outcome::Skipped);
        let status = read(dir.path()).expect("status");
        assert_eq!(status["configured_at"], 5);
        assert!(status.get("last_scan").is_none());

        secure_file::write_private(&path, r#"{"version": 9, "last_scan": 5}"#).expect("w");
        record(&claude_event("s"), &Outcome::Skipped);
        assert!(read(dir.path()).expect("status").get("last_scan").is_none());
    }
}
