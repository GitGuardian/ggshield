//! The per-agent output contracts. One transcription of `output_result()` per
//! adapter in `ggshield/verticals/ai/agents/`.
//!
//! The schemas disagree about which key blocks, which events can block at
//! all, whether a warning is carried, whether anything is printed when the action
//! is allowed, and what the exit code means. Getting one wrong produces a verdict
//! the agent silently ignores, not an error.

use serde_json::{Map, Value};

use crate::subcommands::secret::scan::ai_hook::claude_tool_output;
use crate::subcommands::secret::scan::ai_hook::payload::{Agent, EventType, Payload, Tool};

pub struct HookResult<'a> {
    pub block: bool,
    pub message: String,
    // Only read by the macOS desktop notification; the other platforms have
    // no notifier yet, so this is dead there until one is added.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub nbr_secrets: usize,
    pub payload: &'a Payload,
    /// Set when the action is allowed but the user must be warned, typically
    /// because the scan could not run at all.
    pub warning: String,
    /// Shown to the user on a block, never to the model. Only set for agents
    /// where `has_user_only_channel()` holds.
    pub user_message: String,
    /// The text of the field only the model reads, where
    /// `has_agent_only_channel()` holds. Empty: the field gets `message`.
    pub agent_message: String,
    /// The matched values, for an output that is redacted rather than replaced
    /// whole (see `Payload::is_file_change`).
    pub matches: Vec<String>,
}

impl<'a> HookResult<'a> {
    pub fn allow(payload: &'a Payload) -> Self {
        HookResult {
            block: false,
            message: String::new(),
            nbr_secrets: 0,
            payload,
            warning: String::new(),
            user_message: String::new(),
            agent_message: String::new(),
            matches: Vec::new(),
        }
    }

    pub fn allow_with_warning(payload: &'a Payload, warning: String) -> Self {
        HookResult {
            warning,
            ..HookResult::allow(payload)
        }
    }

    pub fn block(payload: &'a Payload, message: String, nbr_secrets: usize) -> Self {
        HookResult {
            block: true,
            message,
            nbr_secrets,
            payload,
            warning: String::new(),
            user_message: String::new(),
            agent_message: String::new(),
            matches: Vec::new(),
        }
    }
}

/// What an adapter decided to emit: a JSON document on stdout, (Codex's
/// unknown-event branch) a bare message on stderr, or (Vibe's passthrough)
/// nothing at all.
///
/// Serializable because the payload debounce stores one, so a second hook fired
/// for the same event replays the same verdict.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Emission {
    Stdout(Value, i32),
    Stderr(String, i32),
    /// No output whatsoever. Distinct from `Stdout({})`: Vibe's documented
    /// passthrough is an empty stdout, and a bare `{}` is not that.
    Silent(i32),
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut map = Map::new();
    for (key, value) in pairs {
        map.insert(key.into(), value);
    }
    Value::Object(map)
}

fn deny_pre_tool_use(message: &str) -> Value {
    obj(vec![(
        "hookSpecificOutput",
        obj(vec![
            ("hookEventName", "PreToolUse".into()),
            ("permissionDecision", "deny".into()),
            ("permissionDecisionReason", message.into()),
        ]),
    )])
}

fn decision_block(message: &str) -> Value {
    obj(vec![
        ("decision", "block".into()),
        ("reason", Value::from(message)),
    ])
}

/// Whether this agent lets the hook replace the tool's output before the model
/// reads it, so a PostToolUse block withholds the secret rather than only
/// warning about it after the fact.
///
/// Drives three things that must agree: the replacement `emission()` sends, the
/// wording `message::from_secrets()` picks, and whether `ai_hook.rs` raises the
/// "already leaked" desktop notification.
pub fn can_redact_tool_output(payload: &Payload) -> bool {
    payload.event_type == EventType::PostToolUse
        && match payload.agent {
            // `updatedToolOutput` must match the tool's own output schema.
            // Claude Code silently ignores a value that does not and shows the
            // original, so only the shapes captured from a real payload count;
            // `claude_updated_tool_output` builds exactly those, and
            // `claude_capability_matches_the_shapes_it_can_build` locks the two
            // together.
            Agent::Claude => {
                matches!(payload.tool, Some(Tool::Bash | Tool::Read))
                    || payload.is_file_change()
                    || claude_tool_output::replace(payload, "").is_some()
            }
            Agent::Junie => junie_output_is_replaceable(payload),
            // `decision: "block"` already replaces the tool result, whatever
            // the tool, so Codex needs no extra field in the response. Only the
            // model is protected: Codex also records the raw output in a
            // rollout file of its own, which no hook can reach, so the wording
            // says the output never reached the agent and claims nothing about
            // what is on disk.
            // `decision: "deny"` replaces `tool_output_text`, the field the
            // model reads, so like Codex the reason we send is all it gets and
            // the tool matters no more than it does there. Vibe also keeps the
            // raw output in its session journal, which the session redaction
            // helper cleans once the turn ends.
            // Copilot CLI sends "Tool result blocked: <reason>" to the model in
            // place of the output, whatever the tool (checked on the request
            // bodies of 1.0.83 and 1.0.104). Its session log on disk still
            // records the raw output it handed the hook.
            // Grok Build CLI hands the model `updatedToolOutput` in place of any
            // tool's output when the value is a string.
            Agent::Codex | Agent::Vibe | Agent::Copilot | Agent::Grok => true,
            // Grok Build can replace an MCP tool's output only, and the rest cannot
            // at all. Until each is established against a real payload they
            // keep the leaked wording: telling someone to rotate a secret that
            // never left is a nuisance, telling them not to rotate one that did
            // is a breach.
            Agent::Cursor | Agent::Kiro | Agent::VsCode => false,
        }
}

/// Whether a finding on this event stops the call, or keeps the output from the model.
/// A block the agent ignores, or shows as a warning only, does not count.
pub fn can_block(payload: &Payload) -> bool {
    match payload.event_type {
        // The Kiro IDE sends the prompt to the model anyway. It spells the event in
        // PascalCase, the CLI in camelCase.
        EventType::UserPrompt => {
            payload.agent != Agent::Kiro
                || payload.raw.get("hook_event_name").and_then(Value::as_str)
                    != Some("UserPromptSubmit")
        }
        EventType::PreToolUse => true,
        // The model never reads the content of a file change, so nothing is withheld.
        EventType::PostToolUse => can_redact_tool_output(payload) && !payload.is_file_change(),
        // Carries nothing to scan.
        EventType::Other => false,
    }
}

/// Whether Junie's `updatedToolOutput` replaces all the text the model reads.
/// Junie 26.12.2 replaces the result's `output` with it, and the model reads
/// `output` followed by `json`, so a result that carries `json` keeps it.
fn junie_output_is_replaceable(payload: &Payload) -> bool {
    payload.raw.get("tool_response").is_some_and(|response| {
        response.get("output").is_some_and(Value::is_string) && response.get("json").is_none()
    })
}

/// `Agent.has_user_only_channel()`: whether a block on this event can carry text
/// the user sees and the model never reads, so the false-positive hint can go
/// there. A field that also reached the model would hand it the very command we
/// keep from it, so each arm rests on the agent's code or a live session.
pub fn has_user_only_channel(payload: &Payload) -> bool {
    let event = payload.event_type;
    match payload.agent {
        // `systemMessage`, checked against the request bodies sent to the model.
        Agent::Claude => true,
        // `systemMessage` becomes a UI warning; only `additionalContext` reaches
        // the model (codex-rs/hooks/src/events/*.rs). Other events use stderr.
        Agent::Codex => matches!(
            event,
            EventType::UserPrompt | EventType::PreToolUse | EventType::PostToolUse
        ),
        // `systemMessage` is shown as hook progress, which no prompt reads; on
        // any other block VS Code aborts before showing it.
        Agent::VsCode => matches!(event, EventType::PreToolUse | EventType::PostToolUse),
        // Grok Build's hook docs: `user_message` is shown in the client, only
        // `agent_message` goes to the agent, and a blocked prompt never reaches it.
        Agent::Cursor => matches!(event, EventType::UserPrompt | EventType::PreToolUse),
        // A post_tool deny shows `system_message` as a UI notice; a pre_tool deny
        // drops it (vibe/core/hooks/_pre_tool.py, _post_tool.py).
        Agent::Vibe => event == EventType::PostToolUse,
        // Copilot CLI parses hook output in its native runtime, so where it sends
        // `systemMessage` is unknown; Junie reads it only on session events; Kiro
        // has no JSON protocol. Grok's docs do not say whether the model reads
        // `systemMessage` on a block.
        Agent::Copilot | Agent::Grok | Agent::Junie | Agent::Kiro => false,
    }
}

/// Whether only the user reads the block message, so it carries no
/// instructions for the agent. Where it is unknown whether the model reads it
/// (Codex's reason, Copilot's blocked prompt, Kiro's stderr, Vibe's pre_tool
/// reason), the message keeps them.
pub fn only_the_user_reads_the_message(payload: &Payload) -> bool {
    has_agent_only_channel(payload)
        || payload.event_type == EventType::UserPrompt
            // A blocked prompt never reaches the model. VS Code's
            // `continue: false` stops the run before any model turn. Junie
            // repeats the reason as `additionalContext`, which the model reads.
            && matches!(payload.agent, Agent::Claude | Agent::Cursor | Agent::VsCode)
}

/// `Agent.renders_markdown()`: whether the agent renders the block message as
/// markdown. Where it shows the raw text, the message goes out as plain text.
/// Agents nobody has watched yet keep markdown.
pub fn renders_markdown(payload: &Payload) -> bool {
    match payload.agent {
        // Raw on every event: Claude Code CLI 2.1.346 and Codex 0.177.4 TUIs,
        // and the Claude Desktop "View details" of a blocked prompt.
        Agent::Claude | Agent::Codex => false,
        // Copilot CLI 1.0.125 renders a blocked prompt, and shows a tool
        // event's reason raw.
        Agent::Copilot => payload.event_type == EventType::UserPrompt,
        Agent::Cursor | Agent::Grok | Agent::VsCode | Agent::Junie | Agent::Kiro | Agent::Vibe => {
            true
        }
    }
}

/// `Agent.has_agent_only_channel()`: whether a block carries a second field
/// that only the model reads: Cursor's `agent_message` on a tool call.
pub fn has_agent_only_channel(payload: &Payload) -> bool {
    payload.agent == Agent::Cursor && payload.event_type == EventType::PreToolUse
}

/// `user_message` added to a block under the agent's user-only key. A no-op when
/// empty, which is every event `has_user_only_channel()` rules out.
fn with_user_message(mut value: Value, key: &str, user_message: &str) -> Value {
    if let Value::Object(map) = &mut value
        && !user_message.is_empty()
    {
        map.insert(key.into(), user_message.into());
    }
    value
}

const REDACTED: &str = "[redacted by ggshield]";

/// `value` with every match replaced in each of its strings, keys and shape
/// untouched. The API matched the serialized output, so a match can still be
/// JSON-escaped, and a diff spreads a multi-line secret over several
/// `structuredPatch` lines, so each line of a match is replaced on its own too.
fn redact(value: &Value, matches: &[String]) -> Value {
    let mut needles: Vec<String> = Vec::new();
    for raw in matches {
        let decoded =
            serde_json::from_str::<String>(&format!("\"{raw}\"")).unwrap_or_else(|_| raw.clone());
        needles.extend(
            decoded
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(String::from),
        );
        needles.push(decoded);
        needles.push(raw.clone());
    }
    // Longest first, so a whole match goes before any of its lines.
    needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    needles.dedup();
    redact_strings(value, &needles)
}

fn redact_strings(value: &Value, needles: &[String]) -> Value {
    match value {
        Value::String(text) => Value::String(
            needles
                .iter()
                .fold(text.clone(), |text, needle| text.replace(needle, REDACTED)),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_strings(item, needles))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (key.clone(), redact_strings(item, needles)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The output Claude Code hands the model in place of the one that held the
/// secret, in that tool's own shape. `None` for a tool whose shape we have not
/// captured, which falls back to warning about a leak that did happen.
fn claude_updated_tool_output(result: &HookResult) -> Option<Value> {
    let payload = result.payload;
    let message = result.message.as_str();
    if redacts_file_change(result) {
        return payload
            .raw
            .get("tool_response")
            .map(|output| redact(output, &result.matches));
    }
    match payload.tool? {
        Tool::Bash => Some(obj(vec![
            ("stdout", message.into()),
            ("stderr", "".into()),
            ("interrupted", false.into()),
            ("isImage", false.into()),
        ])),
        Tool::Read => {
            let lines = message.lines().count().max(1);
            Some(obj(vec![
                ("type", "text".into()),
                (
                    "file",
                    obj(vec![
                        ("filePath", tool_file_path(payload).into()),
                        ("content", message.into()),
                        ("numLines", lines.into()),
                        ("startLine", 1.into()),
                        ("totalLines", lines.into()),
                    ]),
                ),
            ]))
        }
        Tool::Mcp | Tool::Other => claude_tool_output::replace(payload, message),
    }
}

/// Nothing of a file change reaches the model, so for a secret found in one the
/// agent carries on and only the user is told. An unscanned one has no secret
/// and follows `ai_hook_failure_policy` like any other output.
fn redacts_file_change(result: &HookResult) -> bool {
    result.nbr_secrets > 0 && result.payload.is_file_change()
}

/// The path Claude sent in `tool_input`, so the replacement names the file the
/// agent asked for. Falls back to the payload identifier, which is that path
/// resolved against the event's cwd.
pub(crate) fn tool_file_path(payload: &Payload) -> &str {
    payload
        .raw
        .get("tool_input")
        .and_then(|input| input.get("file_path"))
        .and_then(Value::as_str)
        .unwrap_or(&payload.identifier)
}

/// Claude's PostToolUse block. Carries `updatedToolOutput` when the tool's shape
/// is one we can rebuild, which is what keeps the secret out of both the model's
/// context and the session transcript on disk.
fn claude_post_tool_use(result: &HookResult) -> Value {
    let message = result.message.as_str();
    let Some(replacement) = claude_updated_tool_output(result) else {
        return decision_block(message);
    };
    let hook_output = obj(vec![
        ("hookEventName", "PostToolUse".into()),
        ("updatedToolOutput", replacement),
    ]);
    if redacts_file_change(result) {
        let for_user = [message, result.user_message.as_str()]
            .into_iter()
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n");
        return obj(vec![
            ("continue", true.into()),
            ("systemMessage", for_user.into()),
            ("hookSpecificOutput", hook_output),
        ]);
    }
    let mut value = decision_block(message);
    if let Value::Object(map) = &mut value {
        map.insert("hookSpecificOutput".into(), hook_output);
    }
    value
}

/// Claude's UserPromptSubmit block. Without `suppressOriginalPrompt`, Claude
/// Code ends the block message with "Original prompt:" and the submitted text,
/// so the very secret we blocked is shown back to the user and written to the
/// session transcript inside that message.
fn claude_user_prompt_block(message: &str) -> Value {
    let mut value = decision_block(message);
    if let Value::Object(map) = &mut value {
        map.insert(
            "hookSpecificOutput".into(),
            obj(vec![
                ("hookEventName", "UserPromptSubmit".into()),
                ("suppressOriginalPrompt", true.into()),
            ]),
        );
    }
    value
}

/// The block message followed by the user-only hint, when there is one.
fn joined(message: &str, user_message: &str) -> String {
    if user_message.is_empty() {
        message.to_string()
    } else {
        format!("{message}\n\n{user_message}")
    }
}

fn allow_with_optional_warning(warning: &str) -> Value {
    let mut pairs = vec![("continue", true.into())];
    if !warning.is_empty() {
        pairs.push(("systemMessage", warning.into()));
    }
    obj(pairs)
}

pub fn emission(result: &HookResult) -> Emission {
    let message = result.message.as_str();
    let event = result.payload.event_type;
    match result.payload.agent {
        // vibe.py: the event type plays no part here, a plain allow prints
        // nothing, and the keys are `system_message` and `deny`.
        Agent::Vibe => {
            if result.block {
                Emission::Stdout(
                    with_user_message(
                        obj(vec![
                            ("decision", "deny".into()),
                            ("reason", Value::from(message)),
                        ]),
                        "system_message",
                        &result.user_message,
                    ),
                    0,
                )
            } else if !result.warning.is_empty() {
                Emission::Stdout(
                    obj(vec![("system_message", result.warning.clone().into())]),
                    0,
                )
            } else {
                Emission::Silent(0)
            }
        }

        // claude_code.py
        Agent::Claude => Emission::Stdout(
            if !result.block {
                allow_with_optional_warning(&result.warning)
            } else {
                let value = match event {
                    EventType::PostToolUse => claude_post_tool_use(result),
                    // Claude Code shows no `systemMessage` on a blocked prompt,
                    // and only the user reads its reason, so the hint goes there.
                    EventType::UserPrompt => {
                        claude_user_prompt_block(&joined(message, &result.user_message))
                    }
                    EventType::PreToolUse => deny_pre_tool_use(message),
                    // Should not happen; Claude's "universal" fields.
                    EventType::Other => obj(vec![
                        ("continue", false.into()),
                        ("stopReason", message.into()),
                    ]),
                };
                // A redacted file change and a blocked prompt already show the
                // hint in their message.
                if redacts_file_change(result) || event == EventType::UserPrompt {
                    value
                } else {
                    with_user_message(value, "systemMessage", &result.user_message)
                }
            },
            0,
        ),

        // Junie CLI, which this hook serves alone. Its hook API is Claude
        // Code's, so the verdict schema is too, except on PostToolUse.
        Agent::Junie => Emission::Stdout(
            if !result.block {
                allow_with_optional_warning(&result.warning)
            } else {
                match event {
                    // Junie has not been shown to ignore a top-level
                    // `additionalContext` the way Claude Code does, so the
                    // block carries one.
                    EventType::UserPrompt => obj(vec![
                        ("decision", "block".into()),
                        ("reason", message.into()),
                        ("additionalContext", message.into()),
                    ]),
                    EventType::PreToolUse => deny_pre_tool_use(message),
                    // Junie 26.12.2 drops `updatedToolOutput` from a
                    // `decision: "block"`, so the replacement goes alone. A block
                    // keeps the output and hands the model the reason.
                    EventType::PostToolUse if can_redact_tool_output(result.payload) => {
                        obj(vec![(
                            "hookSpecificOutput",
                            obj(vec![
                                ("hookEventName", "PostToolUse".into()),
                                ("updatedToolOutput", message.into()),
                            ]),
                        )])
                    }
                    EventType::PostToolUse => decision_block(message),
                    // SessionStart, Stop, StopFailure, SessionEnd and
                    // PermissionRequest land here; `continue: false` is the one
                    // key every Junie event honours.
                    EventType::Other => obj(vec![
                        ("continue", false.into()),
                        ("stopReason", message.into()),
                    ]),
                }
            },
            0,
        ),

        // codex.py. No `additionalContext` (Codex shows the decision reason in
        // the transcript), `systemMessage` carries only the user-only hint, and
        // the unknown-event branch goes to stderr with exit 2.
        Agent::Codex => {
            if result.block {
                let user = |value| with_user_message(value, "systemMessage", &result.user_message);
                match event {
                    EventType::PreToolUse => Emission::Stdout(user(deny_pre_tool_use(message)), 0),
                    EventType::UserPrompt | EventType::PostToolUse => {
                        Emission::Stdout(user(decision_block(message)), 0)
                    }
                    EventType::Other => Emission::Stderr(message.to_string(), 2),
                }
            } else if !result.warning.is_empty() {
                Emission::Stdout(
                    obj(vec![("systemMessage", result.warning.clone().into())]),
                    0,
                )
            } else {
                Emission::Stdout(Value::Object(Map::new()), 0)
            }
        }

        // cursor.py. It folds the fail-open warning into the same `user_message`
        // field as a block reason, appends the user-only hint there and never to
        // `agent_message`, and PostToolUse cannot block at all.
        Agent::Cursor => {
            let message = if result.message.is_empty() {
                result.warning.as_str()
            } else {
                message
            };
            let for_user = [message, result.user_message.as_str()]
                .into_iter()
                .filter(|text| !text.is_empty())
                .collect::<Vec<_>>()
                .join("\n\n");
            match event {
                EventType::UserPrompt => Emission::Stdout(
                    obj(vec![
                        ("continue", (!result.block).into()),
                        ("user_message", for_user.into()),
                    ]),
                    0,
                ),
                EventType::PreToolUse => Emission::Stdout(
                    obj(vec![
                        (
                            "permission",
                            if result.block { "deny" } else { "allow" }.into(),
                        ),
                        ("user_message", for_user.into()),
                        (
                            "agent_message",
                            if result.agent_message.is_empty() {
                                message
                            } else {
                                &result.agent_message
                            }
                            .into(),
                        ),
                    ]),
                    0,
                ),
                EventType::PostToolUse => Emission::Stdout(Value::Object(Map::new()), 0),
                EventType::Other => {
                    Emission::Stdout(Value::Object(Map::new()), if result.block { 2 } else { 0 })
                }
            }
        }

        // vscode.py, and copilot.py which subclasses it. Copilot overrides
        // exactly one case: a blocked prompt, because it ignores the inherited
        // `{"continue": false}` but honours `{"decision": "block"}`.
        Agent::VsCode | Agent::Copilot => Emission::Stdout(
            if !result.block {
                allow_with_optional_warning(&result.warning)
            } else {
                let user = |value| with_user_message(value, "systemMessage", &result.user_message);
                match event {
                    EventType::PreToolUse => user(deny_pre_tool_use(message)),
                    EventType::PostToolUse => user(decision_block(message)),
                    EventType::UserPrompt if result.payload.agent == Agent::Copilot => {
                        decision_block(message)
                    }
                    _ => obj(vec![
                        ("continue", false.into()),
                        ("stopReason", message.into()),
                    ]),
                }
            },
            0,
        ),

        // Grok reads Claude's `decision` key, but a PostToolUse replacement must
        // be a string or Grok's own output shape, never Claude's: Grok drops any
        // other object and the model reads the original output.
        Agent::Grok => Emission::Stdout(
            if !result.block {
                allow_with_optional_warning(&result.warning)
            } else {
                match event {
                    EventType::UserPrompt => decision_block(message),
                    EventType::PreToolUse => obj(vec![
                        ("decision", "deny".into()),
                        ("reason", message.into()),
                    ]),
                    EventType::PostToolUse => {
                        let mut value = decision_block(message);
                        if let Value::Object(map) = &mut value {
                            map.insert(
                                "hookSpecificOutput".into(),
                                obj(vec![
                                    ("hookEventName", "PostToolUse".into()),
                                    ("updatedToolOutput", message.into()),
                                ]),
                            );
                        }
                        value
                    }
                    EventType::Other => obj(vec![
                        ("continue", false.into()),
                        ("stopReason", message.into()),
                    ]),
                }
            },
            0,
        ),

        // Kiro, which this hook serves alone: its Python adapter declines every
        // payload, so there is nothing to mirror here. There is no JSON verdict
        // protocol on either surface: Kiro reads exit 2 as "blocked" and
        // forwards the stderr text to the model.
        Agent::Kiro => {
            if result.block {
                match event {
                    // Constraint: the Kiro IDE does not honour a non-zero exit on
                    // its prompt-submit trigger, so the prompt reaches the model
                    // anyway and the verdict is advisory there. It blocks on the CLI.
                    EventType::UserPrompt | EventType::PreToolUse => {
                        Emission::Stderr(message.to_string(), 2)
                    }
                    // Nothing to block after the fact; ai_hook.rs raises the desktop
                    // notification for PostToolUse.
                    EventType::PostToolUse | EventType::Other => Emission::Silent(0),
                }
            } else if !result.warning.is_empty() {
                // A fail-open warning is text for the model, not a block, so the
                // exit code stays 0.
                Emission::Stderr(result.warning.clone(), 0)
            } else {
                Emission::Silent(0)
            }
        }
    }
}

/// Prints one emission, whether it was just decided or replayed from the
/// debounce, and returns the process exit code.
pub fn emit(emission: Emission) -> i32 {
    match emission {
        Emission::Stdout(value, code) => {
            println!("{value}");
            code
        }
        Emission::Stderr(message, code) => {
            eprintln!("{message}");
            code
        }
        Emission::Silent(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subcommands::secret::scan::ai_hook::payload::Tool;
    use serde_json::json;
    use yare::parameterized;

    fn payload(agent: Agent, event_type: EventType) -> Payload {
        payload_with_tool(agent, event_type, Some(Tool::Bash))
    }

    fn payload_with_tool(agent: Agent, event_type: EventType, tool: Option<Tool>) -> Payload {
        Payload {
            event_type,
            tool,
            content: String::new(),
            identifier: "id".into(),
            agent,
            cwd: String::new(),
            raw: Value::Object(Default::default()),
            read_range: None,
        }
    }

    /// stdout bytes for a result, or `None` when the adapter writes to stderr or
    /// emits nothing at all.
    fn emitted(result: &HookResult) -> Option<String> {
        match emission(result) {
            Emission::Stdout(value, _) => Some(value.to_string()),
            Emission::Stderr(..) | Emission::Silent(..) => None,
        }
    }

    fn blocked(agent: Agent, event: EventType) -> Option<String> {
        let p = payload(agent, event);
        emitted(&HookResult::block(&p, "nope".into(), 1))
    }

    fn blocked_tool(agent: Agent, event: EventType, tool: Option<Tool>) -> Option<String> {
        let p = payload_with_tool(agent, event, tool);
        emitted(&HookResult::block(&p, "nope".into(), 1))
    }

    fn allowed(agent: Agent, event: EventType) -> Option<String> {
        let p = payload(agent, event);
        emitted(&HookResult::allow(&p))
    }

    fn warned(agent: Agent, event: EventType) -> Option<String> {
        let p = payload(agent, event);
        emitted(&HookResult::allow_with_warning(&p, "could not scan".into()))
    }

    const DENY: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"nope"}}"#;

    /// GIVEN an allow, a fail-open warning and a block on each Vibe event
    /// WHEN they are emitted
    /// THEN an allow prints nothing at all, a block denies in snake_case, and the
    /// verdict is the same whatever the event — Vibe's schema ignores it.
    #[test]
    fn vibe_contract() {
        for event in [
            EventType::UserPrompt,
            EventType::PreToolUse,
            EventType::PostToolUse,
            EventType::Other,
        ] {
            let p = payload(Agent::Vibe, event);
            assert!(
                matches!(emission(&HookResult::allow(&p)), Emission::Silent(0)),
                "vibe must emit nothing when allowing {event:?}"
            );
            assert_eq!(
                blocked(Agent::Vibe, event).as_deref(),
                Some(r#"{"decision":"deny","reason":"nope"}"#),
                "{event:?}"
            );
            assert_eq!(
                warned(Agent::Vibe, event).as_deref(),
                Some(r#"{"system_message":"could not scan"}"#),
                "{event:?}"
            );
        }
    }

    /// GIVEN an allow, a fail-open warning and a block on each Claude event
    /// WHEN they are emitted
    /// THEN the JSON is Claude's hook contract, and Claude is the only adapter that
    /// repeats the reason as `additionalContext`.
    #[test]
    fn claude_contract() {
        assert_eq!(
            allowed(Agent::Claude, EventType::PreToolUse).as_deref(),
            Some(r#"{"continue":true}"#)
        );
        assert_eq!(
            warned(Agent::Claude, EventType::PreToolUse).as_deref(),
            Some(r#"{"continue":true,"systemMessage":"could not scan"}"#)
        );
        assert_eq!(
            blocked(Agent::Claude, EventType::PreToolUse).as_deref(),
            Some(DENY)
        );
        // A Bash output is replaced, so the model reads the block message
        // instead of the output that held the secret.
        assert_eq!(
            blocked(Agent::Claude, EventType::PostToolUse).as_deref(),
            Some(
                r#"{"decision":"block","reason":"nope","hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":{"stdout":"nope","stderr":"","interrupted":false,"isImage":false}}}"#
            )
        );
        // A blocked prompt carries no additionalContext: Claude Code reads that
        // field only under hookSpecificOutput, and a blocked prompt is erased
        // without a model turn, so nothing could be delivered anyway. It
        // suppresses the original prompt, which would otherwise be echoed back
        // in the block message, secret included.
        assert_eq!(
            blocked(Agent::Claude, EventType::UserPrompt).as_deref(),
            Some(
                r#"{"decision":"block","reason":"nope","hookSpecificOutput":{"hookEventName":"UserPromptSubmit","suppressOriginalPrompt":true}}"#
            )
        );
        assert_eq!(
            blocked(Agent::Claude, EventType::Other).as_deref(),
            Some(r#"{"continue":false,"stopReason":"nope"}"#)
        );
    }

    /// GIVEN a block carrying a message for the user, on every agent and event
    /// with a user-only field
    /// WHEN it is emitted
    /// THEN it rides once in that agent's user-only field and never in a field
    /// the model reads.
    #[test]
    fn the_user_message_rides_in_the_user_only_field_of_each_agent() {
        let mut covered = Vec::new();
        for agent in crate::subcommands::secret::scan::ai_hook::payload::AGENTS {
            for event in [
                EventType::UserPrompt,
                EventType::PreToolUse,
                EventType::PostToolUse,
                EventType::Other,
            ] {
                let p = payload(agent, event);
                if !has_user_only_channel(&p) {
                    continue;
                }
                covered.push((agent, event));
                let result = HookResult {
                    user_message: "for the user".into(),
                    ..HookResult::block(&p, "nope".into(), 1)
                };
                let out = emitted(&result).expect("a user-only field is json");
                let value: Value = serde_json::from_str(&out).expect("valid json");
                assert_eq!(
                    out.matches("for the user").count(),
                    1,
                    "{agent:?}/{event:?}: {out}"
                );
                match agent {
                    Agent::Cursor => {
                        assert_eq!(value["user_message"], "nope\n\nfor the user", "{event:?}");
                        if event == EventType::PreToolUse {
                            assert_eq!(value["agent_message"], "nope");
                        }
                    }
                    Agent::Vibe => assert_eq!(value["system_message"], "for the user"),
                    // Claude Code shows no `systemMessage` on a blocked prompt.
                    Agent::Claude if event == EventType::UserPrompt => {
                        assert_eq!(value["reason"], "nope\n\nfor the user");
                        assert!(value.get("systemMessage").is_none(), "{out}");
                    }
                    _ => assert_eq!(
                        value["systemMessage"], "for the user",
                        "{agent:?}/{event:?}"
                    ),
                }
            }
        }
        // Codex's stderr branch, VS Code's aborted prompt, Vibe's pre_tool and
        // Grok Build's unblockable PostToolUse have no such field.
        use EventType::*;
        let expected = [
            (Agent::Claude, UserPrompt),
            (Agent::Claude, PreToolUse),
            (Agent::Claude, PostToolUse),
            (Agent::Claude, Other),
            (Agent::Codex, UserPrompt),
            (Agent::Codex, PreToolUse),
            (Agent::Codex, PostToolUse),
            (Agent::Cursor, UserPrompt),
            (Agent::Cursor, PreToolUse),
            (Agent::VsCode, PreToolUse),
            (Agent::VsCode, PostToolUse),
            (Agent::Vibe, PostToolUse),
        ];
        for pair in &expected {
            assert!(covered.contains(pair), "{pair:?} not covered: {covered:?}");
        }
        assert_eq!(covered.len(), expected.len(), "{covered:?}");
    }

    /// GIVEN an allow, a warning and a block on each Codex event
    /// WHEN they are emitted
    /// THEN allowing is a bare `{}`, a block carries no `additionalContext`, and an
    /// unknown event goes to stderr with exit 2.
    #[test]
    fn codex_contract() {
        // Allowing emits a bare {}, not {"continue": true}.
        assert_eq!(
            allowed(Agent::Codex, EventType::PreToolUse).as_deref(),
            Some("{}")
        );
        assert_eq!(
            warned(Agent::Codex, EventType::PreToolUse).as_deref(),
            Some(r#"{"systemMessage":"could not scan"}"#)
        );
        assert_eq!(
            blocked(Agent::Codex, EventType::PreToolUse).as_deref(),
            Some(DENY)
        );
        // No additionalContext: Codex would show the reason twice.
        assert_eq!(
            blocked(Agent::Codex, EventType::PostToolUse).as_deref(),
            Some(r#"{"decision":"block","reason":"nope"}"#)
        );
        // Unknown event: stderr and exit 2, nothing on stdout.
        let p = payload(Agent::Codex, EventType::Other);
        match emission(&HookResult::block(&p, "nope".into(), 1)) {
            Emission::Stderr(message, code) => {
                assert_eq!(message, "nope");
                assert_eq!(code, 2);
            }
            _ => panic!("Codex must not emit JSON for an unknown event"),
        }
    }

    /// GIVEN an allow, a warning and a block on each Cursor event
    /// WHEN they are emitted
    /// THEN prompts use `continue`/`user_message`, tool calls use `permission`,
    /// PostToolUse is always a bare `{}`, and the warning rides in `user_message`.
    #[test]
    fn cursor_contract() {
        assert_eq!(
            allowed(Agent::Cursor, EventType::UserPrompt).as_deref(),
            Some(r#"{"continue":true,"user_message":""}"#)
        );
        assert_eq!(
            blocked(Agent::Cursor, EventType::UserPrompt).as_deref(),
            Some(r#"{"continue":false,"user_message":"nope"}"#)
        );
        assert_eq!(
            allowed(Agent::Cursor, EventType::PreToolUse).as_deref(),
            Some(r#"{"permission":"allow","user_message":"","agent_message":""}"#)
        );
        assert_eq!(
            blocked(Agent::Cursor, EventType::PreToolUse).as_deref(),
            Some(r#"{"permission":"deny","user_message":"nope","agent_message":"nope"}"#)
        );
        // A block with a text for the model sends each reader its own.
        let p = payload(Agent::Cursor, EventType::PreToolUse);
        let result = HookResult {
            agent_message: "for the model".into(),
            ..HookResult::block(&p, "for the user".into(), 1)
        };
        assert_eq!(
            emitted(&result).as_deref(),
            Some(
                r#"{"permission":"deny","user_message":"for the user","agent_message":"for the model"}"#
            )
        );
        // Cursor cannot block after the fact: PostToolUse is always a bare {}.
        assert_eq!(
            blocked(Agent::Cursor, EventType::PostToolUse).as_deref(),
            Some("{}")
        );
        // The fail-open warning rides in user_message, not systemMessage.
        assert_eq!(
            warned(Agent::Cursor, EventType::UserPrompt).as_deref(),
            Some(r#"{"continue":true,"user_message":"could not scan"}"#)
        );
    }

    /// GIVEN an allow and a block on each VS Code event
    /// WHEN they are emitted
    /// THEN tool calls use the deny/block shapes, and a blocked prompt stops the run
    /// with `stopReason` rather than cancelling the prompt.
    #[test]
    fn vscode_contract() {
        assert_eq!(
            allowed(Agent::VsCode, EventType::PreToolUse).as_deref(),
            Some(r#"{"continue":true}"#)
        );
        assert_eq!(
            blocked(Agent::VsCode, EventType::PreToolUse).as_deref(),
            Some(DENY)
        );
        assert_eq!(
            blocked(Agent::VsCode, EventType::PostToolUse).as_deref(),
            Some(r#"{"decision":"block","reason":"nope"}"#)
        );
        // A blocked prompt stops the run rather than cancelling the prompt.
        assert_eq!(
            blocked(Agent::VsCode, EventType::UserPrompt).as_deref(),
            Some(r#"{"continue":false,"stopReason":"nope"}"#)
        );
    }

    /// GIVEN the same results emitted for Copilot and for VS Code
    /// WHEN every event is compared
    /// THEN they agree everywhere except a blocked prompt.
    #[test]
    fn copilot_differs_from_vscode_only_on_a_blocked_prompt() {
        assert_eq!(
            blocked(Agent::Copilot, EventType::UserPrompt).as_deref(),
            Some(r#"{"decision":"block","reason":"nope"}"#)
        );
        for event in [
            EventType::PreToolUse,
            EventType::PostToolUse,
            EventType::Other,
        ] {
            assert_eq!(
                blocked(Agent::Copilot, event),
                blocked(Agent::VsCode, event),
                "copilot must inherit vscode for {event:?}"
            );
            assert_eq!(
                allowed(Agent::Copilot, event),
                allowed(Agent::VsCode, event)
            );
        }
    }

    /// GIVEN each Junie event, allowed, warned and blocked
    /// WHEN it is emitted
    /// THEN the schema is Claude Code's, which is what Junie's hook API
    /// deliberately copies: `permissionDecision` denies a tool call, `decision`
    /// blocks a prompt, and an allow always prints `continue: true`.
    #[test]
    fn junie_contract() {
        assert_eq!(
            blocked(Agent::Junie, EventType::PreToolUse).as_deref(),
            Some(
                r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"nope"}}"#
            )
        );
        assert_eq!(
            blocked(Agent::Junie, EventType::UserPrompt).as_deref(),
            Some(r#"{"decision":"block","reason":"nope","additionalContext":"nope"}"#)
        );
        assert_eq!(
            blocked(Agent::Junie, EventType::PostToolUse).as_deref(),
            Some(r#"{"decision":"block","reason":"nope"}"#)
        );
        assert_eq!(
            blocked(Agent::Junie, EventType::Other).as_deref(),
            Some(r#"{"continue":false,"stopReason":"nope"}"#)
        );
        for event in [
            EventType::UserPrompt,
            EventType::PreToolUse,
            EventType::PostToolUse,
            EventType::Other,
        ] {
            assert_eq!(
                allowed(Agent::Junie, event).as_deref(),
                Some(r#"{"continue":true}"#),
                "{event:?}"
            );
            assert_eq!(
                warned(Agent::Junie, event).as_deref(),
                Some(r#"{"continue":true,"systemMessage":"could not scan"}"#),
                "{event:?}"
            );
        }
    }

    /// GIVEN a secret in a Junie tool output, in the `tool_response` shapes of
    /// Junie 26.12.2: text only, text with `json`, and no text
    /// WHEN the block is emitted
    /// THEN only the text-only output is replaced by the message, without a
    /// `decision`, which would make Junie drop the replacement; the others are
    /// blocked, and `can_redact_tool_output`, which picks the wording, agrees.
    #[parameterized(
        bash = { json!({"output": "K=secret", "exit_code": 0, "stdout": "K=secret", "stderr": "", "interrupted": false, "isImage": false}), true },
        with_json = { json!({"output": "done", "json": {"K": "secret"}}), false },
        no_output = { json!({"json": {"K": "secret"}}), false },
    )]
    fn junie_replaces_a_text_only_output(tool_response: Value, replaced: bool) {
        let p = Payload {
            raw: json!({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": tool_response}),
            ..payload(Agent::Junie, EventType::PostToolUse)
        };
        assert_eq!(can_redact_tool_output(&p), replaced);

        let value = emitted_json(&HookResult::block(&p, "nope".into(), 1));
        let expected = if replaced {
            json!({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": "nope"}})
        } else {
            json!({"decision": "block", "reason": "nope"})
        };
        assert_eq!(value, expected);
    }

    /// GIVEN a secret in a file Claude just read
    /// WHEN the block is emitted
    /// THEN the replacement is the Read tool's own output shape, naming the file
    /// the agent asked for.
    #[test]
    fn a_replaced_read_uses_the_read_output_shape() {
        let mut p = payload_with_tool(Agent::Claude, EventType::PostToolUse, Some(Tool::Read));
        p.raw = serde_json::json!({"tool_input": {"file_path": "/tmp/creds.env"}});
        let emitted = emitted(&HookResult::block(&p, "line one\nline two".into(), 1))
            .expect("claude emits json");
        let value: Value = serde_json::from_str(&emitted).expect("valid json");
        let file = &value["hookSpecificOutput"]["updatedToolOutput"]["file"];
        assert_eq!(
            value["hookSpecificOutput"]["updatedToolOutput"]["type"],
            "text"
        );
        assert_eq!(file["filePath"], "/tmp/creds.env");
        assert_eq!(file["content"], "line one\nline two");
        assert_eq!(file["numLines"], 2);
        assert_eq!(file["startLine"], 1);
        assert_eq!(file["totalLines"], 2);
    }

    /// GIVEN a Claude tool whose output shape we cannot rebuild
    /// WHEN the block is emitted
    /// THEN no replacement is sent, because Claude Code silently ignores a value
    /// that does not match the schema and would show the original output.
    #[test]
    fn an_unknown_claude_tool_gets_no_replacement() {
        for tool in [Some(Tool::Mcp), Some(Tool::Other), None] {
            assert_eq!(
                blocked_tool(Agent::Claude, EventType::PostToolUse, tool).as_deref(),
                Some(r#"{"decision":"block","reason":"nope"}"#),
                "{tool:?}"
            );
        }
    }

    /// GIVEN a secret in the output of a Claude Code MCP tool
    /// WHEN the block is emitted
    /// THEN the model reads the message in place of the output, in the MCP
    /// content block form.
    #[test]
    fn a_withheld_mcp_output_is_the_message() {
        let p = Payload {
            raw: serde_json::json!({
                "tool_name": "mcp__s__t",
                "tool_response": [{"type": "text", "text": "FAKE_CANARY_0123456789"}],
            }),
            ..payload_with_tool(Agent::Claude, EventType::PostToolUse, Some(Tool::Mcp))
        };
        let emitted =
            emitted(&HookResult::block(&p, "withheld".into(), 1)).expect("claude emits json");
        let value: Value = serde_json::from_str(&emitted).expect("valid json");
        assert_eq!(value["decision"], "block");
        assert_eq!(
            value["hookSpecificOutput"]["updatedToolOutput"],
            serde_json::json!([{"type": "text", "text": "withheld"}])
        );
    }

    /// GIVEN every tool
    /// WHEN Claude's capability flag and the shape builder are compared
    /// THEN they agree. They are two matches that must not drift: claiming a
    /// redaction we do not send would tell the user a leaked secret was safe.
    #[test]
    fn claude_capability_matches_the_shapes_it_can_build() {
        let mut payloads: Vec<Payload> = [
            Some(Tool::Bash),
            Some(Tool::Read),
            Some(Tool::Mcp),
            Some(Tool::Other),
            None,
        ]
        .into_iter()
        .map(|tool| payload_with_tool(Agent::Claude, EventType::PostToolUse, tool))
        .collect();
        payloads.extend([claude_edit_payload(), claude_write_payload()]);
        // A file tool whose response we have not captured, or that carries none.
        let mut multi_edit = claude_edit_payload();
        multi_edit.raw["tool_name"] = "MultiEdit".into();
        let mut no_response = claude_write_payload();
        no_response.raw["tool_response"] = Value::Null;
        payloads.extend([multi_edit, no_response]);
        for (tool, raw) in [
            (
                Tool::Other,
                serde_json::json!({"tool_name": "WebFetch", "tool_response": {"result": "x"}}),
            ),
            (
                Tool::Other,
                serde_json::json!({"tool_name": "WebSearch", "tool_response": {"results": []}}),
            ),
            (
                Tool::Other,
                serde_json::json!({"tool_name": "Agent", "tool_response": {"content": []}}),
            ),
            (
                Tool::Other,
                serde_json::json!({"tool_name": "Agent", "tool_response": {"agentId": "a"}}),
            ),
            (
                Tool::Other,
                serde_json::json!({"tool_name": "Grep", "tool_response": {"content": "x"}}),
            ),
            (
                Tool::Other,
                serde_json::json!({"tool_name": "Grep", "tool_response": {"filenames": []}}),
            ),
            (
                Tool::Other,
                serde_json::json!({"tool_name": "Glob", "tool_response": {"filenames": []}}),
            ),
            (
                Tool::Mcp,
                serde_json::json!({"tool_name": "mcp__s__t", "tool_response": "x"}),
            ),
        ] {
            payloads.push(Payload {
                raw,
                ..payload_with_tool(Agent::Claude, EventType::PostToolUse, Some(tool))
            });
        }

        for p in &payloads {
            assert_eq!(
                can_redact_tool_output(p),
                claude_updated_tool_output(&HookResult::block(p, "nope".into(), 1)).is_some(),
                "{:?} {}",
                p.tool,
                p.raw["tool_name"]
            );
        }
    }

    /// A `PostToolUse` payload as Claude Code 2.1.323 sent it for an Edit.
    fn claude_edit_payload() -> Payload {
        claude_post_tool_use_payload(serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Edit",
            "tool_input": {
                "file_path": "/private/tmp/proj/notes.txt",
                "old_string": "MARKER_EDIT_ME",
                "new_string": "MARKER_EDITED",
                "replace_all": false
            },
            "tool_response": {
                "filePath": "/private/tmp/proj/notes.txt",
                "oldString": "MARKER_EDIT_ME",
                "newString": "MARKER_EDITED",
                "originalFile": "line one\nline two MARKER_KEEP_ALPHA\nline three\nline four MARKER_EDIT_ME\nline five\n",
                "structuredPatch": [{
                    "oldStart": 1, "oldLines": 5, "newStart": 1, "newLines": 5,
                    "lines": [
                        " line one",
                        " line two MARKER_KEEP_ALPHA",
                        " line three",
                        "-line four MARKER_EDIT_ME",
                        "+line four MARKER_EDITED",
                        " line five"
                    ]
                }],
                "userModified": false,
                "replaceAll": false
            }
        }))
    }

    /// A `PostToolUse` payload as Claude Code 2.1.323 sent it for a Write that
    /// overwrites a file.
    fn claude_write_payload() -> Payload {
        claude_post_tool_use_payload(serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Write",
            "tool_input": {
                "file_path": "/private/tmp/proj/new.txt",
                "content": "bye MARKER_WRITE_OVER"
            },
            "tool_response": {
                "type": "update",
                "filePath": "/private/tmp/proj/new.txt",
                "content": "bye MARKER_WRITE_OVER",
                "structuredPatch": [{
                    "oldStart": 1, "oldLines": 1, "newStart": 1, "newLines": 1,
                    "lines": [
                        "-hello MARKER_WRITE_NEW",
                        "\\ No newline at end of file",
                        "+bye MARKER_WRITE_OVER",
                        "\\ No newline at end of file"
                    ]
                }],
                "originalFile": "hello MARKER_WRITE_NEW",
                "userModified": false
            }
        }))
    }

    fn claude_post_tool_use_payload(raw: Value) -> Payload {
        Payload {
            raw,
            ..payload_with_tool(Agent::Claude, EventType::PostToolUse, Some(Tool::Other))
        }
    }

    fn emitted_json(result: &HookResult) -> Value {
        serde_json::from_str(&emitted(result).expect("claude emits json")).expect("valid json")
    }

    /// Every string in `value`, keys excluded.
    fn strings(value: &Value) -> Vec<String> {
        match value {
            Value::String(text) => vec![text.clone()],
            Value::Array(items) => items.iter().flat_map(strings).collect(),
            Value::Object(map) => map.values().flat_map(strings).collect(),
            _ => Vec::new(),
        }
    }

    /// GIVEN a secret in a file Claude Code just edited or wrote
    /// WHEN the verdict is emitted
    /// THEN the agent is not blocked, the user is told through `systemMessage`,
    /// and the output stored in the transcript is the real one, same keys and
    /// values, with the secret replaced everywhere it appears.
    #[test]
    fn a_claude_file_change_is_redacted_without_blocking() {
        for (p, secret) in [
            (claude_edit_payload(), "MARKER_KEEP_ALPHA"),
            (claude_write_payload(), "MARKER_WRITE_NEW"),
        ] {
            let mut result = HookResult::block(&p, "a secret was removed".into(), 1);
            result.matches = vec![secret.into()];
            let value = emitted_json(&result);

            assert_eq!(value["continue"], true);
            assert_eq!(value["systemMessage"], "a secret was removed");
            assert!(value.get("decision").is_none(), "{value}");
            assert!(value.get("reason").is_none(), "{value}");
            assert_eq!(value["hookSpecificOutput"]["hookEventName"], "PostToolUse");

            let original = &p.raw["tool_response"];
            let redacted = &value["hookSpecificOutput"]["updatedToolOutput"];
            let expected: Value =
                serde_json::from_str(&original.to_string().replace(secret, REDACTED))
                    .expect("valid json");
            assert_eq!(redacted, &expected);
            assert!(!redacted.to_string().contains(secret), "{redacted}");

            // The false-positive hint follows the message in the one
            // `systemMessage`, never replacing it.
            result.user_message = "the hint".into();
            let value = emitted_json(&result);
            assert_eq!(value["systemMessage"], "a secret was removed\n\nthe hint");
        }
    }

    /// GIVEN a multi-line secret, matched JSON-escaped in the serialized output
    /// and spread over several diff lines
    /// WHEN the Edit output is redacted
    /// THEN no line of it survives anywhere, and the lines around it do.
    #[test]
    fn a_multi_line_secret_is_redacted_from_the_diff_lines_too() {
        let key = "-----BEGIN FAKE KEY-----\nAAAAfakefakefakefake\nBBBBfakefakefakefake\n-----END FAKE KEY-----";
        let mut p = claude_edit_payload();
        p.raw["tool_response"]["originalFile"] = format!("before\n{key}\nafter\n").into();
        p.raw["tool_response"]["structuredPatch"][0]["lines"] = key
            .lines()
            .map(|line| format!(" {line}"))
            .chain(["-before".into(), "+after".into()])
            .collect();
        let escaped = serde_json::to_string(key).expect("a json string");
        let mut result = HookResult::block(&p, "nope".into(), 1);
        result.matches = vec![escaped[1..escaped.len() - 1].to_string()];

        let value = emitted_json(&result);
        let redacted = strings(&value["hookSpecificOutput"]["updatedToolOutput"]);
        for line in key.lines() {
            assert!(
                redacted.iter().all(|text| !text.contains(line)),
                "{line} in {redacted:?}"
            );
        }
        assert!(redacted.contains(&"-before".to_string()), "{redacted:?}");
        assert!(redacted.contains(&"+after".to_string()), "{redacted:?}");
    }

    /// GIVEN a Claude Code Edit the hook could not scan, under
    /// `ai_hook_failure_policy: block` (a block with no secret)
    /// WHEN the verdict is emitted
    /// THEN it is the plain block, with no output replacement.
    #[test]
    fn an_unscanned_claude_file_change_keeps_the_block() {
        let p = claude_edit_payload();
        assert_eq!(
            emitted(&HookResult::block(&p, "not scanned".into(), 0)).as_deref(),
            Some(r#"{"decision":"block","reason":"not scanned"}"#)
        );
    }

    /// GIVEN a secret in a MultiEdit output, a tool Claude Code 2.1.323 does not
    /// have and whose shape was never captured
    /// WHEN the verdict is emitted
    /// THEN it keeps the plain block.
    #[test]
    fn an_uncaptured_file_tool_keeps_the_block() {
        let mut p = claude_edit_payload();
        p.raw["tool_name"] = "MultiEdit".into();
        assert_eq!(
            emitted(&HookResult::block(&p, "nope".into(), 1)).as_deref(),
            Some(r#"{"decision":"block","reason":"nope"}"#)
        );
    }

    /// GIVEN each agent and each event
    /// WHEN the redaction capability is read
    /// THEN only PostToolUse can redact, only on the agents proven to replace an
    /// output, and Codex does so whatever the tool.
    #[test]
    fn only_proven_agents_report_that_they_can_withhold_an_output() {
        for event in [
            EventType::UserPrompt,
            EventType::PreToolUse,
            EventType::Other,
        ] {
            for agent in crate::subcommands::secret::scan::ai_hook::payload::AGENTS {
                assert!(
                    !can_redact_tool_output(&payload(agent, event)),
                    "{agent:?}/{event:?} is not a tool output"
                );
            }
        }
        // Codex, Vibe, Copilot and Grok replace the tool result whatever the
        // tool, so none needs a shape of its own and every tool redacts.
        for agent in [Agent::Codex, Agent::Vibe, Agent::Copilot, Agent::Grok] {
            for tool in [Some(Tool::Bash), Some(Tool::Read), Some(Tool::Mcp), None] {
                assert!(
                    can_redact_tool_output(&payload_with_tool(agent, EventType::PostToolUse, tool)),
                    "{agent:?}/{tool:?}"
                );
            }
        }
        for agent in [Agent::Cursor, Agent::Junie, Agent::Kiro, Agent::VsCode] {
            assert!(
                !can_redact_tool_output(&payload(agent, EventType::PostToolUse)),
                "{agent:?} has no verified way to replace an output"
            );
        }
    }

    /// GIVEN an allow, a fail-open warning and a block on each Grok event
    /// WHEN they are emitted
    /// THEN a tool call is denied with Grok's own `decision`, a blocked output is
    /// replaced by the message as a plain string, and nothing is user-only.
    #[test]
    fn grok_contract() {
        assert_eq!(
            allowed(Agent::Grok, EventType::PreToolUse).as_deref(),
            Some(r#"{"continue":true}"#)
        );
        assert_eq!(
            warned(Agent::Grok, EventType::PostToolUse).as_deref(),
            Some(r#"{"continue":true,"systemMessage":"could not scan"}"#)
        );
        assert_eq!(
            blocked(Agent::Grok, EventType::UserPrompt).as_deref(),
            Some(r#"{"decision":"block","reason":"nope"}"#)
        );
        assert_eq!(
            blocked(Agent::Grok, EventType::PreToolUse).as_deref(),
            Some(r#"{"decision":"deny","reason":"nope"}"#)
        );
        // Grok drops a Claude-shaped object here, so the replacement is a
        // string whatever the tool.
        for tool in [Some(Tool::Bash), Some(Tool::Read), Some(Tool::Mcp), None] {
            assert_eq!(
                blocked_tool(Agent::Grok, EventType::PostToolUse, tool).as_deref(),
                Some(
                    r#"{"decision":"block","reason":"nope","hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":"nope"}}"#
                ),
                "{tool:?}"
            );
        }
        assert_eq!(
            blocked(Agent::Grok, EventType::Other).as_deref(),
            Some(r#"{"continue":false,"stopReason":"nope"}"#)
        );
    }

    /// `(stderr text, exit code)`, or `None` when the adapter emits nothing.
    fn stderr_of(result: &HookResult) -> Option<(String, i32)> {
        match emission(result) {
            Emission::Stderr(message, code) => Some((message, code)),
            Emission::Silent(..) => None,
            Emission::Stdout(value, _) => panic!("unexpected stdout: {value}"),
        }
    }

    /// GIVEN an allow, a fail-open warning and a block on each Kiro event
    /// WHEN they are emitted
    /// THEN nothing ever reaches stdout: a block on a prompt or a tool call is
    /// stderr with exit 2, a warning is stderr with exit 0, and everything else is
    /// silent.
    #[test]
    fn kiro_contract() {
        for event in [
            EventType::UserPrompt,
            EventType::PreToolUse,
            EventType::PostToolUse,
            EventType::Other,
        ] {
            let p = payload(Agent::Kiro, event);
            assert_eq!(stderr_of(&HookResult::allow(&p)), None, "{event:?}");
            assert_eq!(
                stderr_of(&HookResult::allow_with_warning(&p, "could not scan".into())),
                Some(("could not scan".to_string(), 0)),
                "{event:?}"
            );
        }

        // Only the two events Kiro can still act on block, and exit 2 is what it
        // reads as "blocked".
        for event in [EventType::UserPrompt, EventType::PreToolUse] {
            let p = payload(Agent::Kiro, event);
            assert_eq!(
                stderr_of(&HookResult::block(&p, "nope".into(), 1)),
                Some(("nope".to_string(), 2)),
                "{event:?}"
            );
        }
        // Too late to block: ai_hook.rs notifies instead.
        for event in [EventType::PostToolUse, EventType::Other] {
            let p = payload(Agent::Kiro, event);
            assert_eq!(
                stderr_of(&HookResult::block(&p, "nope".into(), 1)),
                None,
                "{event:?}"
            );
        }
    }
}
