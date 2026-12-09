//! Claude Code `updatedToolOutput` for the tools other than Bash, Read and file
//! changes, in the `tool_response` shape pinned from the `toolUseResult` records
//! of Claude Code 2.1.327 to 2.1.340 session files.
//!
//! Only MCP tools qualify. The others keep the leaked wording:
//! - WebFetch, WebSearch and Agent: a model writes their output (the fetch
//!   model's summary, the server-side search, the subagent), so a secret in it
//!   has already been sent to a model before the hook runs.
//! - Grep and Glob: no output of theirs has been captured, so their shape is
//!   unknown.

use serde_json::{Value, json};

use crate::subcommands::secret::scan::ai_hook::payload::{Payload, Tool};

/// `message` in the form of the tool's `tool_response`, or `None` when that
/// form is not one we have captured.
pub(super) fn replace(payload: &Payload, message: &str) -> Option<Value> {
    if payload.tool != Some(Tool::Mcp) {
        return None;
    }
    match payload.raw.get("tool_response")? {
        Value::String(_) => Some(message.into()),
        Value::Array(_) => Some(json!([{"type": "text", "text": message}])),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subcommands::secret::scan::ai_hook::payload::{Agent, EventType};

    fn post_tool_use(tool: Tool, raw: Value) -> Payload {
        Payload {
            event_type: EventType::PostToolUse,
            tool: Some(tool),
            content: String::new(),
            identifier: "id".into(),
            agent: Agent::Claude,
            cwd: String::new(),
            raw,
            read_range: None,
        }
    }

    /// GIVEN an MCP response as a string or as content blocks
    /// WHEN it is replaced
    /// THEN the replacement is the message in that form.
    #[test]
    fn an_mcp_response_keeps_its_form() {
        let string = post_tool_use(
            Tool::Mcp,
            json!({"tool_name": "mcp__s__t", "tool_response": "FAKE_CANARY"}),
        );
        assert_eq!(replace(&string, "msg"), Some(json!("msg")));
        let blocks = post_tool_use(
            Tool::Mcp,
            json!({"tool_name": "mcp__s__t",
                   "tool_response": [{"type": "text", "text": "FAKE_CANARY"}]}),
        );
        assert_eq!(
            replace(&blocks, "msg"),
            Some(json!([{"type": "text", "text": "msg"}]))
        );
    }

    /// GIVEN a tool whose output a model wrote, one never captured, or an MCP
    /// response in another form
    /// WHEN it is replaced
    /// THEN there is no replacement, so the hook keeps the leaked wording.
    #[test]
    fn other_tools_and_forms_have_no_replacement() {
        let cases = [
            (
                Tool::Other,
                json!({"tool_name": "WebFetch", "tool_response": {"result": "x"}}),
            ),
            (
                Tool::Other,
                json!({"tool_name": "WebSearch", "tool_response": {"results": []}}),
            ),
            (
                Tool::Other,
                json!({"tool_name": "Agent", "tool_response": {"content": []}}),
            ),
            (
                Tool::Other,
                json!({"tool_name": "Grep", "tool_response": {"content": "x"}}),
            ),
            (
                Tool::Other,
                json!({"tool_name": "Glob", "tool_response": {"filenames": []}}),
            ),
            (
                Tool::Mcp,
                json!({"tool_name": "mcp__s__t", "tool_response": {"a": 1}}),
            ),
            (Tool::Mcp, json!({"tool_name": "mcp__s__t"})),
        ];
        for (tool, raw) in cases {
            assert_eq!(
                replace(&post_tool_use(tool, raw.clone()), "msg"),
                None,
                "{raw}"
            );
        }
    }
}
