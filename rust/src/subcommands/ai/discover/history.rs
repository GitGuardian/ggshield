//! `ai discover --history`: the MCP tool calls that the agents recorded in their
//! transcripts, sent to GitGuardian in batches.

use std::collections::{HashMap, HashSet};
use std::mem::take;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use chrono::{DateTime, FixedOffset, TimeZone, Utc};
use gitguardian_api::api::v1::agent_activity::LogMcpActivities;
use gitguardian_api::models::ai_discovery::AiDiscovery;
use gitguardian_api::models::mcp_activity::McpActivity;
use gitguardian_client::ureq::Client;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use serde_json::{Map, Value, from_str};
use tracing::warn;

use crate::ai_agent::Agent;
use crate::ai_discovery::claude_code::resolve_server_name;
use crate::ai_discovery::configuration::{
    Order, for_each_jsonl_object, for_each_line, load_file, matching_files,
};
use crate::ai_discovery::kiro::{is_mcp_tool_name, split_mcp_tool_name};
use crate::subcommands::ai::discover::timestamp::parse_timestamp;

/// The number of tool calls sent in one request.
const BATCH_SIZE: usize = 500;

/// The `toolFormerData.tool` of a Cursor bubble that calls an MCP tool.
const CURSOR_MCP_TOOL_KIND: i64 = 19;

/// What the history backfill sent. Its JSON form is the `history` of the
/// `--json` output.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BackfillReport {
    /// The tool calls read from the transcripts.
    pub parsed: u64,
    /// The tool calls that GitGuardian recorded.
    pub ingested: u64,
    /// The tool calls that GitGuardian did not record.
    pub skipped: u64,
}

/// Reads the MCP tool calls of every agent and sends them in batches of
/// `BATCH_SIZE`. A batch that fails stops the backfill: the counts then cover
/// what was sent before it.
pub fn backfill(client: &Client, home: &Path, discovery: &AiDiscovery) -> BackfillReport {
    let mut report = BackfillReport::default();
    let mut batch = Vec::new();
    for agent in Agent::ALL {
        let flow = history_events(agent, home, discovery, &mut |activity| {
            batch.push(activity);
            report.parsed += 1;
            if batch.len() >= BATCH_SIZE && !report.send(client, take(&mut batch)) {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        });
        if flow.is_break() {
            return report;
        }
    }
    report.send(client, batch);
    report
}

impl BackfillReport {
    /// Sends `batch` and counts what GitGuardian recorded of it. Returns
    /// `false` if the request failed.
    fn send(&mut self, client: &Client, batch: Vec<McpActivity>) -> bool {
        if batch.is_empty() {
            return true;
        }
        match client.send(&LogMcpActivities::new(batch)) {
            Ok(response) => {
                self.ingested += response.ingested;
                self.skipped += response.skipped;
                true
            }
            Err(error) => {
                warn!("the MCP history could not be sent: {error}");
                false
            }
        }
    }
}

/// Where the tool calls go as they are read. It breaks to stop the reading.
type Emit<'emit> = dyn FnMut(McpActivity) -> ControlFlow<()> + 'emit;

/// Calls `emit` with each MCP tool call that `agent` recorded for the user of
/// `home`, as it is read, until `emit` breaks.
fn history_events(
    agent: Agent,
    home: &Path,
    discovery: &AiDiscovery,
    emit: &mut Emit,
) -> ControlFlow<()> {
    let folder = agent.config_folder(home);
    let context = Context { agent, discovery };
    match agent {
        Agent::ClaudeCode => claude_code_events(&folder, &context, emit),
        Agent::Codex => codex_events(&folder, &context, emit),
        Agent::Copilot => copilot_events(&folder, &context, emit),
        Agent::Cursor => cursor_events(home, &context, emit),
        Agent::Kiro => kiro_events(&folder, &context, emit),
        Agent::Vscode => vscode_events(&folder, &context, emit),
        Agent::Junie | Agent::Vibe => ControlFlow::Continue(()),
    }
}

/// The agent whose history is read, and the discovery that names its servers.
struct Context<'discovery> {
    agent: Agent,
    discovery: &'discovery AiDiscovery,
}

impl Context<'_> {
    /// A tool call of the agent.
    fn activity(
        &self,
        tool: &str,
        server: String,
        model: &str,
        cwd: &str,
        input: Map<String, Value>,
        timestamp: DateTime<FixedOffset>,
    ) -> McpActivity {
        let mut activity = McpActivity::new(
            self.discovery.user.clone(),
            tool,
            server,
            self.agent.name(),
            model,
            cwd,
            input,
        );
        activity.timestamp = Some(timestamp);
        activity
    }

    /// The name of the server that one of the configurations of the agent
    /// names `name`, else `name`.
    fn lookup_server_name(&self, name: &str) -> String {
        for server in &self.discovery.servers {
            if server
                .configurations
                .iter()
                .any(|configuration| configuration.name == name)
            {
                return server.name.clone();
            }
        }
        name.to_owned()
    }
}

/// Claude Code: the `mcp__<server>__<tool>` tool uses of the messages of
/// `projects/*/*.jsonl`, except those of subagents.
fn claude_code_events(folder: &Path, context: &Context, emit: &mut Emit) -> ControlFlow<()> {
    for path in matching_files(folder, "projects/*/*.jsonl", Order::Sorted) {
        for_each_jsonl_object(&path, |entry| {
            for activity in claude_code_entry_events(&entry, context) {
                emit(activity)?;
            }
            ControlFlow::Continue(())
        })?;
    }
    ControlFlow::Continue(())
}

/// The MCP tool uses of one message of a Claude Code transcript.
fn claude_code_entry_events(entry: &Map<String, Value>, context: &Context) -> Vec<McpActivity> {
    if entry.get("isSidechain").is_some_and(is_truthy) {
        return Vec::new();
    }
    let message = entry.get("message").and_then(Value::as_object);
    let Some(blocks) = message
        .and_then(|message| message.get("content"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let Some(timestamp) = entry
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(parse_timestamp)
    else {
        return Vec::new();
    };
    let cwd = text_field(Some(entry), "cwd");
    let model = text_field(message, "model");
    let mut events = Vec::new();
    for block in blocks {
        let Some(block) = block.as_object() else {
            continue;
        };
        if block.get("type").and_then(Value::as_str) != Some("tool_use") {
            continue;
        }
        let raw_name = block
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !raw_name.starts_with("mcp__") {
            continue;
        }
        let parts: Vec<&str> = raw_name.split("__").collect();
        let tool = parts.last().copied().unwrap_or_default();
        let middle = parts
            .get(1..parts.len().saturating_sub(1))
            .unwrap_or_default();
        let joined = middle.join("__");
        let server = joined.strip_prefix("claude_ai_").unwrap_or(&joined);
        events.push(context.activity(
            tool,
            resolve_server_name(server, context.discovery),
            &model,
            &cwd,
            object_field(block, "input"),
            timestamp,
        ));
    }
    events
}

/// Codex: the `function_call` items of `sessions/*/*/*/rollout-*.jsonl` whose
/// namespace is `mcp__<server>__`. The cwd and the model come from the latest
/// `session_meta` and `turn_context` items.
fn codex_events(folder: &Path, context: &Context, emit: &mut Emit) -> ControlFlow<()> {
    for path in matching_files(folder, "sessions/*/*/*/rollout-*.jsonl", Order::Sorted) {
        let mut cwd = String::new();
        let mut model = String::new();
        for_each_jsonl_object(&path, |entry| {
            let Some(payload) = entry.get("payload").and_then(Value::as_object) else {
                return ControlFlow::Continue(());
            };
            match entry.get("type").and_then(Value::as_str) {
                Some("session_meta") => {
                    if let Some(text) = non_empty_text(payload.get("cwd")) {
                        text.clone_into(&mut cwd);
                    }
                    return ControlFlow::Continue(());
                }
                Some("turn_context") => {
                    if let Some(text) = non_empty_text(payload.get("cwd")) {
                        text.clone_into(&mut cwd);
                    }
                    if let Some(text) = non_empty_text(payload.get("model")) {
                        text.clone_into(&mut model);
                    }
                    return ControlFlow::Continue(());
                }
                Some("response_item") => {}
                _ => return ControlFlow::Continue(()),
            }
            if payload.get("type").and_then(Value::as_str) != Some("function_call") {
                return ControlFlow::Continue(());
            }
            let namespace = payload
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some(server) = namespace.strip_prefix("mcp__") else {
                return ControlFlow::Continue(());
            };
            let server = server.strip_suffix("__").unwrap_or(server);
            let tool = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if tool.is_empty() {
                return ControlFlow::Continue(());
            }
            let arguments = payload
                .get("arguments")
                .and_then(Value::as_str)
                .filter(|arguments| !arguments.is_empty())
                .unwrap_or("{}");
            let input = match from_str(arguments) {
                Ok(Value::Object(input)) => input,
                _ => Map::new(),
            };
            let Some(timestamp) = entry
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(parse_timestamp)
            else {
                return ControlFlow::Continue(());
            };
            emit(context.activity(
                tool,
                resolve_server_name(server, context.discovery),
                &model,
                &cwd,
                input,
                timestamp,
            ))
        })?;
    }
    ControlFlow::Continue(())
}

/// Copilot CLI: the `tool.execution_start` events of
/// `session-state/<session>/events.jsonl` that name an MCP server and tool. The
/// cwd comes from the `session.start` event.
fn copilot_events(folder: &Path, context: &Context, emit: &mut Emit) -> ControlFlow<()> {
    for path in matching_files(folder, "session-state/*/events.jsonl", Order::Sorted) {
        let mut cwd = String::new();
        for_each_jsonl_object(&path, |line| {
            let data = line.get("data").and_then(Value::as_object);
            match line.get("type").and_then(Value::as_str) {
                Some("session.start") => {
                    let folder = data
                        .and_then(|data| data.get("context"))
                        .and_then(|context| context.get("cwd"))
                        .and_then(Value::as_str);
                    if let Some(folder) = folder {
                        folder.clone_into(&mut cwd);
                    }
                    return ControlFlow::Continue(());
                }
                Some("tool.execution_start") => {}
                _ => return ControlFlow::Continue(()),
            }
            let server = text_field(data, "mcpServerName");
            let tool = text_field(data, "mcpToolName");
            if server.is_empty() || tool.is_empty() {
                return ControlFlow::Continue(());
            }
            let Some(timestamp) = line
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(parse_timestamp)
            else {
                return ControlFlow::Continue(());
            };
            let input = data
                .map(|data| object_field(data, "arguments"))
                .unwrap_or_default();
            emit(context.activity(
                &tool,
                context.lookup_server_name(&server),
                "",
                &cwd,
                input,
                timestamp,
            ))
        })?;
    }
    ControlFlow::Continue(())
}

/// Kiro: the `tool_call` entries of `sessions/*/sess_*/messages.jsonl` whose
/// tool is an MCP tool. The transcripts name neither a model nor a cwd.
fn kiro_events(folder: &Path, context: &Context, emit: &mut Emit) -> ControlFlow<()> {
    for path in matching_files(folder, "sessions/*/sess_*/messages.jsonl", Order::Sorted) {
        for_each_jsonl_object(&path, |entry| {
            let Some(payload) = entry.get("payload").and_then(Value::as_object) else {
                return ControlFlow::Continue(());
            };
            if payload.get("type").and_then(Value::as_str) != Some("tool_call") {
                return ControlFlow::Continue(());
            }
            let Some(raw_name) = payload.get("toolName").and_then(Value::as_str) else {
                return ControlFlow::Continue(());
            };
            if !is_mcp_tool_name(raw_name) {
                return ControlFlow::Continue(());
            }
            let Some(timestamp) = entry
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(parse_timestamp)
            else {
                return ControlFlow::Continue(());
            };
            let name = split_mcp_tool_name(raw_name, context.discovery);
            emit(context.activity(
                &name.tool,
                name.server,
                "",
                "",
                object_field(payload, "args"),
                timestamp,
            ))
        })?;
    }
    ControlFlow::Continue(())
}

/// VS Code: the serialized MCP tool invocations of
/// `workspaceStorage/<hash>/chatSessions/*.jsonl`, once per tool call. An
/// invocation has no time: it takes the latest time found in its session up to
/// its line. The cwd is the folder of the workspace.
fn vscode_events(folder: &Path, context: &Context, emit: &mut Emit) -> ControlFlow<()> {
    let mut by_workspace: Vec<(PathBuf, Vec<PathBuf>)> = Vec::new();
    for session in matching_files(
        folder,
        "workspaceStorage/*/chatSessions/*.jsonl",
        Order::Sorted,
    ) {
        let Some(workspace) = session.parent().and_then(Path::parent) else {
            continue;
        };
        match by_workspace.last_mut() {
            Some((last, sessions)) if last == workspace => sessions.push(session),
            _ => by_workspace.push((workspace.to_owned(), vec![session])),
        }
    }
    for (workspace, sessions) in by_workspace {
        let cwd = load_file(&workspace.join("workspace.json"))
            .and_then(|data| {
                data.get("folder")
                    .and_then(Value::as_str)
                    .map(|folder| folder.strip_prefix("file://").unwrap_or(folder).to_owned())
            })
            .unwrap_or_default();
        for session in sessions {
            vscode_session_events(&session, &cwd, context, emit)?;
        }
    }
    ControlFlow::Continue(())
}

fn vscode_session_events(
    path: &Path,
    cwd: &str,
    context: &Context,
    emit: &mut Emit,
) -> ControlFlow<()> {
    let mut seen = HashSet::new();
    let mut last_time: Option<DateTime<FixedOffset>> = None;
    for_each_line(path, |line| {
        let Ok(line) = from_str::<Value>(&String::from_utf8_lossy(line)) else {
            return ControlFlow::Continue(());
        };
        let objects = line.get("v").map(nested_objects).unwrap_or_default();
        let mut line_max: Option<i64> = None;
        for object in &objects {
            if let Some(Value::Number(number)) = object.get("timestamp") {
                let millis = number
                    .as_i64()
                    .or_else(|| number.as_f64().map(|value| value as i64));
                if let Some(millis) = millis {
                    line_max = Some(line_max.map_or(millis, |max| max.max(millis)));
                }
            }
        }
        if let Some(candidate) =
            line_max.and_then(|millis| Utc.timestamp_millis_opt(millis).single())
        {
            let candidate = candidate.fixed_offset();
            if last_time.is_none_or(|last| candidate > last) {
                last_time = Some(candidate);
            }
        }
        for invocation in objects {
            let is_mcp = invocation.get("kind").and_then(Value::as_str)
                == Some("toolInvocationSerialized")
                && invocation
                    .get("source")
                    .and_then(|source| source.get("type"))
                    .and_then(Value::as_str)
                    == Some("mcp");
            if !is_mcp {
                continue;
            }
            let tool_call_id = text_field(Some(invocation), "toolCallId");
            if tool_call_id.is_empty() || seen.contains(&tool_call_id) {
                continue;
            }
            let Some(timestamp) = last_time else {
                continue;
            };
            let source = invocation.get("source").and_then(Value::as_object);
            let server = text_field(source, "label");
            let tool_id = text_field(Some(invocation), "toolId");
            if server.is_empty() || tool_id.is_empty() {
                continue;
            }
            let input = invocation
                .get("toolSpecificData")
                .and_then(Value::as_object)
                .map(|data| object_field(data, "rawInput"))
                .unwrap_or_default();
            emit(context.activity(
                strip_vscode_prefix(&tool_id, &server),
                context.lookup_server_name(&server),
                "",
                cwd,
                input,
                timestamp,
            ))?;
            seen.insert(tool_call_id);
        }
        ControlFlow::Continue(())
    })
}

/// The objects in `value`, depth first, each object before the objects it
/// holds.
fn nested_objects(value: &Value) -> Vec<&Map<String, Value>> {
    match value {
        Value::Object(object) => {
            let mut objects = vec![object];
            for value in object.values() {
                objects.extend(nested_objects(value));
            }
            objects
        }
        Value::Array(list) => list.iter().flat_map(nested_objects).collect(),
        _ => Vec::new(),
    }
}

/// `tool_id` without the `mcp_<server>_` prefix that VS Code puts before the
/// name of a tool, where `<server>` is the server name lowercased, each run of
/// other characters than ASCII letters, digits and `-` replaced with `_`, and
/// cut to 13 characters.
fn strip_vscode_prefix<'tool_id>(tool_id: &'tool_id str, server: &str) -> &'tool_id str {
    let mut mangled = String::new();
    let mut in_run = false;
    for character in server.chars() {
        if character.is_ascii_alphanumeric() || character == '-' {
            mangled.push(character);
            in_run = false;
        } else if !in_run {
            mangled.push('_');
            in_run = true;
        }
    }
    let mangled: String = mangled.to_lowercase().chars().take(13).collect();
    tool_id
        .strip_prefix(&format!("mcp_{mangled}_"))
        .unwrap_or(tool_id)
}

/// Cursor: the bubbles of its chat database that call an MCP tool. The
/// database is in `~/.config/Cursor/User/globalStorage/state.vscdb`, on every
/// operating system. The cwd of a chat comes from the composer headers, else
/// from a user bubble of the chat, and its model from the chat data.
fn cursor_events(home: &Path, context: &Context, emit: &mut Emit) -> ControlFlow<()> {
    let database = home
        .join(".config")
        .join("Cursor")
        .join("User")
        .join("globalStorage")
        .join("state.vscdb");
    if !database.is_file() {
        return ControlFlow::Continue(());
    }
    let connection = match Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY)
    {
        Ok(connection) => connection,
        Err(error) => {
            warn!(
                "Cursor: could not open chat database {}: {error}",
                database.display()
            );
            return ControlFlow::Continue(());
        }
    };
    read_cursor_bubbles(&connection, context, emit).unwrap_or_else(|error| {
        warn!("Cursor: read failed on {}: {error}", database.display());
        ControlFlow::Continue(())
    })
}

/// Calls `emit` with the tool call of each bubble of the chat database, as it
/// is read, until `emit` breaks. The tool calls read before an error are sent.
fn read_cursor_bubbles(
    connection: &Connection,
    context: &Context,
    emit: &mut Emit,
) -> rusqlite::Result<ControlFlow<()>> {
    let mut cwd_by_composer = composer_cwds(connection);
    let mut model_by_composer: HashMap<String, String> = HashMap::new();
    let mut statement = connection.prepare(
        "SELECT substr(key, 10, 36) AS composer_id, value FROM cursorDiskKV \
         WHERE key LIKE 'bubbleId:%' AND json_extract(value, '$.toolFormerData.tool') = ?",
    )?;
    let mut rows = statement.query([CURSOR_MCP_TOOL_KIND])?;
    while let Some(row) = rows.next()? {
        let composer_id: String = row.get(0)?;
        let raw = text_of(row.get_ref(1)?);
        if !cwd_by_composer.contains_key(&composer_id) {
            let cwd = composer_cwd_from_bubbles(connection, &composer_id)?;
            cwd_by_composer.insert(composer_id.clone(), cwd);
        }
        if !model_by_composer.contains_key(&composer_id) {
            let model = composer_model(connection, &composer_id)?;
            model_by_composer.insert(composer_id.clone(), model);
        }
        let cwd = cwd_by_composer.get(&composer_id).map_or("", String::as_str);
        let model = model_by_composer
            .get(&composer_id)
            .map_or("", String::as_str);
        if let Some(event) = raw.and_then(|raw| cursor_bubble_event(&raw, cwd, model, context))
            && emit(event).is_break()
        {
            return Ok(ControlFlow::Break(()));
        }
    }
    Ok(ControlFlow::Continue(()))
}

/// The text of a column that holds JSON as text or as bytes.
fn text_of(value: ValueRef) -> Option<String> {
    match value {
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
            Some(String::from_utf8_lossy(bytes).into_owned())
        }
        _ => None,
    }
}

/// The tool call of a Cursor bubble. The `params` of its `toolFormerData`
/// name the server and the tool, and its `rawArgs` hold the arguments.
fn cursor_bubble_event(
    raw: &str,
    cwd: &str,
    model: &str,
    context: &Context,
) -> Option<McpActivity> {
    let bubble: Map<String, Value> = from_str(raw).ok()?;
    let empty = Map::new();
    let tool_data = match bubble.get("toolFormerData") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(tool_data)) => tool_data,
        Some(_) => return None,
    };
    let params_text = tool_data
        .get("params")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .unwrap_or("{}");
    let params: Value = from_str(params_text).ok()?;
    let first_tool = params.get("tools")?.as_array()?.first()?.as_object()?;
    let tool = text_field(Some(first_tool), "name");
    let server = text_field(Some(first_tool), "serverName");
    if tool.is_empty() || server.is_empty() {
        return None;
    }
    let raw_args = tool_data
        .get("rawArgs")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .unwrap_or("{}");
    let input = match from_str::<Value>(raw_args) {
        Ok(Value::Object(envelope)) => object_field(&envelope, "args"),
        _ => Map::new(),
    };
    let timestamp = parse_timestamp(bubble.get("createdAt")?.as_str()?)?;
    Some(context.activity(
        &tool,
        context.lookup_server_name(&server),
        model,
        cwd,
        input,
        timestamp,
    ))
}

/// The workspace of each Cursor chat, by composer ID, from the
/// `composer.composerHeaders` item.
fn composer_cwds(connection: &Connection) -> HashMap<String, String> {
    let mut cwds = HashMap::new();
    let headers: Option<String> = connection
        .query_row(
            "SELECT value FROM ItemTable WHERE key = 'composer.composerHeaders'",
            [],
            |row| row.get(0),
        )
        .ok();
    let Some(headers) = headers.and_then(|text| from_str::<Value>(&text).ok()) else {
        return cwds;
    };
    let Some(composers) = headers.get("allComposers").and_then(Value::as_array) else {
        return cwds;
    };
    for header in composers {
        let Some(composer_id) = header.get("composerId").and_then(Value::as_str) else {
            continue;
        };
        let path = header
            .get("workspaceIdentifier")
            .and_then(|identifier| identifier.get("uri"))
            .and_then(|uri| uri.get("path"))
            .and_then(Value::as_str);
        if let Some(path) = path.filter(|path| !path.is_empty()) {
            cwds.insert(composer_id.to_owned(), path.to_owned());
        }
    }
    cwds
}

/// The workspace of a Cursor chat, from the first user bubble of the chat
/// that names one.
fn composer_cwd_from_bubbles(
    connection: &Connection,
    composer_id: &str,
) -> rusqlite::Result<String> {
    let uris: Option<String> = connection
        .query_row(
            "SELECT COALESCE(CAST(json_extract(value, '$.workspaceUris') AS TEXT), '') \
             FROM cursorDiskKV WHERE key LIKE ? AND json_extract(value, '$.type') = 1 \
             AND json_extract(value, '$.workspaceUris') != '[]' LIMIT 1",
            [format!("bubbleId:{composer_id}:%")],
            |row| row.get(0),
        )
        .optional()?;
    let first = uris
        .and_then(|text| from_str::<Value>(&text).ok())
        .and_then(|uris| {
            uris.get(0)
                .and_then(Value::as_str)
                .map(|uri| uri.strip_prefix("file://").unwrap_or(uri).to_owned())
        });
    Ok(first.unwrap_or_default())
}

/// The model of a Cursor chat, from `modelConfig.modelName` of its data.
fn composer_model(connection: &Connection, composer_id: &str) -> rusqlite::Result<String> {
    let model: Option<String> = connection
        .query_row(
            "SELECT json_extract(value, '$.modelConfig.modelName') FROM cursorDiskKV \
             WHERE key = ? AND json_type(value, '$.modelConfig.modelName') = 'text'",
            [format!("composerData:{composer_id}")],
            |row| row.get(0),
        )
        .optional()?;
    Ok(model.unwrap_or_default())
}

/// The text of `key` in `object`, or an empty text when it is missing or not
/// a text.
fn text_field(object: Option<&Map<String, Value>>, key: &str) -> String {
    object
        .and_then(|object| object.get(key))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// The object of `key` in `object`, or an empty object when it is missing or
/// not an object.
fn object_field(object: &Map<String, Value>, key: &str) -> Map<String, Value> {
    match object.get(key) {
        Some(Value::Object(value)) => value.clone(),
        _ => Map::new(),
    }
}

/// The text of `value` when it is a non-empty text.
fn non_empty_text(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// Whether a JSON value counts as true in a condition: `false`, `null`, `0`,
/// empty texts, lists and objects do not.
fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64().is_some_and(|value| value != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(list) => !list.is_empty(),
        Value::Object(object) => !object.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN tool IDs of VS Code and the label of their server
    /// WHEN the server prefix is stripped
    /// THEN only a prefix built from the mangled label is removed.
    #[parameterized(
        plain = { "mcp_github_get_repo", "GitHub", "get_repo" },
        spaces = { "mcp_my_docs_serve_search", "My Docs  Server", "search" },
        cut = { "mcp_abcdefghijklm_tool", "abcdefghijklmnop", "tool" },
        other = { "read_file", "GitHub", "read_file" },
    )]
    fn strips_the_vscode_prefix(tool_id: &str, server: &str, expected: &str) {
        assert_eq!(strip_vscode_prefix(tool_id, server), expected);
    }
}
