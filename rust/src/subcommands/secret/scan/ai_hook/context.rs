//! Whether an agent ran this hook, and the event context its scans carry. Mirrors
//! `is_agent_invoked()` and `build_agent_headers()` in
//! `ggshield/verticals/ai/hooks.py` value for value.

use serde_json::Value;

use crate::subcommands::secret::scan::ai_hook::machine::Header;
use crate::subcommands::secret::scan::ai_hook::payload::Tool;
use crate::subcommands::secret::scan::ai_hook::probe;
use crate::utils::latin1_header_value;

/// File-writing tools, as captured from each agent: Claude Code and Copilot CLI,
/// Codex, Kiro CLI, Kiro IDE and Mistral Vibe.
const WRITE_TOOL_NAMES: [&str; 6] = [
    "edit",
    "write",
    "apply_patch",
    "fs_write",
    "str_replace",
    "file_system.search_replace",
];

/// `SETUP_WARM_UP_SESSION_ID` in hooks.py: the event `machine setup` sends.
const SETUP_WARM_UP_SESSION_ID: &str = "ggshield-machine-setup";

/// The `machine setup` event, which only has the hook read its token.
pub fn is_setup_warm_up(raw: &Value) -> bool {
    raw.get("session_id").and_then(Value::as_str) == Some(SETUP_WARM_UP_SESSION_ID)
}

/// Whether an agent ran this hook. Only these scans carry the machine identity
/// and the hook context: the server counts them as agent activity.
pub fn is_agent_invoked(raw: &Value) -> bool {
    !is_setup_warm_up(raw) && !probe::is_probing()
}

/// The `GGShield-Hook-*` marker and the event context. Never tool input or file
/// content: only names and ids the payload carries, each left out when absent
/// or not sendable as is. `tool` is the event's tool as the scan parsed it.
pub fn headers(raw: &Value, tool: Option<Tool>) -> Vec<Header> {
    let tool_name = first_str(raw, &["tool_name"]);
    [
        ("GGShield-Hook-Origin", "agent"),
        (
            "GGShield-Hook-Event",
            first_str(raw, &["hook_event_name", "hookEventName"]),
        ),
        ("GGShield-Tool-Name", tool_name),
        ("GGShield-Tool-Class", tool_class(tool, tool_name)),
        ("GGShield-MCP-Server", &mcp_server(tool_name)),
        // Grok Build names its session a conversation.
        (
            "GGShield-Session-Id",
            first_str(raw, &["session_id", "conversation_id"]),
        ),
        ("GGShield-Model", first_str(raw, &["model"])),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, header_value(value)?)))
    .collect()
}

/// shell, read, write, mcp or other; "" for an event without a tool.
fn tool_class(tool: Option<Tool>, tool_name: &str) -> &'static str {
    match tool {
        None => "",
        Some(Tool::Bash) => "shell",
        Some(Tool::Read) => "read",
        Some(Tool::Mcp) => "mcp",
        Some(Tool::Other) if WRITE_TOOL_NAMES.contains(&tool_name.to_lowercase().as_str()) => {
            "write"
        }
        Some(Tool::Other) => "other",
    }
}

/// The first of `keys` holding a non-empty string.
pub fn first_str<'a>(raw: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .filter_map(|key| raw.get(*key).and_then(Value::as_str))
        .find(|value| !value.is_empty())
        .unwrap_or_default()
}

/// The MCP server a tool name spells out, or "" when only discovery could tell.
fn mcp_server(tool_name: &str) -> String {
    if tool_name.starts_with("mcp__") {
        // `mcp__{server}__{tool}`, split as `parse_mcp_activity()` splits it.
        let parts: Vec<&str> = tool_name.split("__").collect();
        return parts[1..parts.len() - 1].join("__");
    }
    match tool_name.strip_prefix('@') {
        Some(rest) => rest.split_once('/').map_or("", |(server, _)| server).into(),
        None => String::new(),
    }
}

/// Python's `_header_value()`: latin-1, no surrounding whitespace.
fn header_value(value: &str) -> Option<ureq::http::HeaderValue> {
    if value.is_empty() || value.trim() != value {
        return None;
    }
    latin1_header_value(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sent(raw: Value, tool: Option<Tool>) -> Vec<(&'static str, String)> {
        headers(&raw, tool)
            .into_iter()
            .map(|(name, value)| (name, String::from_utf8_lossy(value.as_bytes()).into()))
            .collect()
    }

    /// GIVEN a Codex call to an MCP tool, which carries a model
    /// WHEN its headers are built
    /// THEN the marker and every context value are sent, the server split out.
    #[test]
    fn an_mcp_call_sends_the_whole_context() {
        let raw = json!({
            "hook_event_name": "PostToolUse", "tool_name": "mcp__git__hub__create",
            "session_id": "s1", "model": "gpt-5.4", "tool_input": {"token": "x"},
        });
        assert_eq!(
            sent(raw, Some(Tool::Mcp)),
            [
                ("GGShield-Hook-Origin", "agent".into()),
                ("GGShield-Hook-Event", "PostToolUse".into()),
                ("GGShield-Tool-Name", "mcp__git__hub__create".into()),
                ("GGShield-Tool-Class", "mcp".into()),
                ("GGShield-MCP-Server", "git__hub".into()),
                ("GGShield-Session-Id", "s1".into()),
                ("GGShield-Model", "gpt-5.4".into()),
            ]
        );
    }

    /// GIVEN a Cursor prompt, whose session is a `conversation_id`
    /// WHEN its headers are built
    /// THEN the conversation is the session, and a prompt has no tool.
    #[test]
    fn cursor_sends_its_conversation_as_the_session() {
        let raw = json!({
            "hook_event_name": "beforeSubmitPrompt", "conversation_id": "c1",
            "model": "default", "prompt": "hello",
        });
        let names: Vec<_> = sent(raw, None).into_iter().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            [
                "GGShield-Hook-Origin",
                "GGShield-Hook-Event",
                "GGShield-Session-Id",
                "GGShield-Model",
            ]
        );
    }

    /// GIVEN tool names of each MCP spelling, and some that only discovery could split
    /// WHEN the server is read from them
    /// THEN only `mcp__{server}__{tool}` and `@{server}/{tool}` name one.
    #[test]
    fn only_unambiguous_spellings_name_an_mcp_server() {
        assert_eq!(
            mcp_server("mcp__claude_ai_Linear__get_issue"),
            "claude_ai_Linear"
        );
        assert_eq!(mcp_server("@github/create_issue"), "github");
        // An odd run of underscores splits as Python splits it.
        assert_eq!(mcp_server("mcp__foo___tool"), "foo");
        for ambiguous in [
            "mcp__tool",
            "mcp_github_create",
            "github-create",
            "Bash",
            "@x",
        ] {
            assert_eq!(mcp_server(ambiguous), "", "{ambiguous}");
        }
    }

    /// GIVEN context values latin-1 cannot hold, or that carry a control character
    /// or surrounding whitespace
    /// WHEN the headers are built
    /// THEN those values are left out and the rest is sent.
    #[test]
    fn values_not_sendable_as_is_are_left_out() {
        let raw = json!({
            "hook_event_name": "PreToolUse", "tool_name": "Bash\n",
            "session_id": " s1", "model": "模型",
        });
        let names: Vec<_> = sent(raw, Some(Tool::Other))
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            [
                "GGShield-Hook-Origin",
                "GGShield-Hook-Event",
                "GGShield-Tool-Class"
            ]
        );
    }

    /// GIVEN parsed tools and tool names from each agent
    /// WHEN they are classed
    /// THEN shell, read and mcp follow the parse, the captured edit tools are
    /// writes, anything else is other, and an event without a tool has no class.
    #[test]
    fn tools_are_classed_from_the_parse_and_the_captured_write_tools() {
        assert_eq!(tool_class(Some(Tool::Bash), "Bash"), "shell");
        assert_eq!(tool_class(Some(Tool::Read), "view"), "read");
        assert_eq!(tool_class(Some(Tool::Mcp), "github-create"), "mcp");
        for write in ["Edit", "Write", "apply_patch", "fs_write", "str_replace"] {
            assert_eq!(tool_class(Some(Tool::Other), write), "write", "{write}");
        }
        assert_eq!(tool_class(Some(Tool::Other), "WebFetch"), "other");
        assert_eq!(tool_class(None, ""), "");
    }

    /// GIVEN `machine setup`'s warm-up event
    /// WHEN asked whether an agent ran it
    /// THEN it is the warm-up, not an agent.
    #[test]
    fn the_setup_warm_up_is_not_agent_invoked() {
        let warm_up = json!({"session_id": "ggshield-machine-setup"});
        assert!(is_setup_warm_up(&warm_up));
        assert!(!is_agent_invoked(&warm_up));
        assert!(is_agent_invoked(&json!({"session_id": "abc"})));
    }
}
