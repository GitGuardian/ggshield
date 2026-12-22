//! `send_mcp_activity()`, from `ggshield/verticals/ai/mcp.py`: report an MCP tool
//! call to GitGuardian, which answers whether the workspace's MCP policies allow
//! it, and each agent's `parse_mcp_activity()`.

use std::ffi::OsString;
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Utc};
use gitguardian_api::api::v1::agent_activity::{LogMcpActivity, SendAiDiscovery};
use gitguardian_api::models::ai_discovery::AiDiscovery;
use gitguardian_api::models::mcp_activity::McpActivity;
use serde_json::{Map, Value};

use crate::ai_discovery::cache::{
    has_changed_from, is_cache_fresh, load_cache, save_cache, touch_cache,
};
use crate::ai_discovery::claude_code::resolve_server_name;
use crate::ai_discovery::discover;
use crate::ai_discovery::kiro::split_mcp_tool_name;
use crate::git::{Git, GitOptions};
use crate::subcommands::secret::scan::ai_hook::api;
use crate::subcommands::secret::scan::ai_hook::config::Config;
use crate::subcommands::secret::scan::ai_hook::payload::{Agent, EventType, Payload, Tool};
use crate::subcommands::secret::scan::ai_hook::user_config::home_dir;
use crate::subcommands::secret::scan::ai_hook::vibe;

/// How long `git config user.email` may run for the user of the discovery.
const GIT_TIMEOUT: Duration = Duration::from_secs(45);

/// `is_mcp_activity_payload()`: an MCP tool call about to run.
pub fn is_mcp_activity(payload: &Payload) -> bool {
    payload.event_type == EventType::PreToolUse && payload.tool == Some(Tool::Mcp)
}

/// Given when GitGuardian could not check an MCP tool call. It names no command:
/// agents such as Cursor pass warnings to the model, which would run it.
pub const UNCHECKED_WARNING: &str = "GitGuardian could not be reached, so this MCP tool \
    call was NOT checked against your organization's policy. The call was allowed anyway.";

/// What the MCP policies decide about one tool call.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Allowed,
    /// Refused, for this reason.
    Refused(String),
    /// No decision came back, so the call is allowed with a warning.
    Unchecked,
}

/// Reports the MCP tool call of `payload` and returns what the MCP policies decide.
pub fn verdict(config: &Config, payload: &Payload) -> Verdict {
    // Taken before the discovery refresh, whose round trips could move the call's minute.
    let at = Utc::now().fixed_offset();
    let Some(discovery) = refresh_discovery(config) else {
        return Verdict::Unchecked;
    };
    match api::send_call(
        config,
        &LogMcpActivity::new(activity(payload, &discovery, at)),
    ) {
        Ok(answer) if answer.allowed => Verdict::Allowed,
        Ok(answer) => Verdict::Refused(answer.reason),
        // Rate limited: the policies gave no decision.
        Err(Some(429)) => Verdict::Unchecked,
        // An instance without MCP policies, such as an older self-hosted one, or
        // a workspace without the feature: a warning on every call would be noise.
        Err(Some(400..=499)) => Verdict::Allowed,
        Err(_) => Verdict::Unchecked,
    }
}

/// `refresh_and_maybe_submit_discovery()`: the cached discovery while it is fresh,
/// else a new one, sent to GitGuardian only when it differs from the cache.
fn refresh_discovery(config: &Config) -> Option<AiDiscovery> {
    let cached = load_cache();
    if let Some(cached) = cached.as_ref()
        && is_cache_fresh()
    {
        return Some(cached.clone());
    }
    let git = Git::new(GitOptions {
        timeout: GIT_TIMEOUT,
        global_config: OsString::new(),
    });
    let mut discovery = discover(&home_dir()?, &git);
    if let Some(cached) = cached {
        // The machine keeps the ID it was first reported under.
        if !cached.user.machine_id.is_empty() {
            discovery
                .user
                .machine_id
                .clone_from(&cached.user.machine_id);
        }
        if !has_changed_from(&discovery, &cached) {
            touch_cache();
            return Some(cached);
        }
    }
    match api::send_call(config, &SendAiDiscovery::new(discovery.clone())) {
        Ok(answer) => {
            save_cache(&answer);
            Some(answer)
        }
        Err(_) => Some(discovery),
    }
}

/// Each agent's `parse_mcp_activity()`: the request that reports the call.
fn activity(payload: &Payload, discovery: &AiDiscovery, at: DateTime<FixedOffset>) -> McpActivity {
    let raw = &payload.raw;
    let tool_name = text(raw, "tool_name");
    let mut cwd = text(raw, "cwd").to_owned();
    let mut model = "";
    let (server, tool) = match payload.agent {
        Agent::Claude => {
            let (server, tool) = split_prefixed(tool_name);
            let server = server.strip_prefix("claude_ai_").unwrap_or(&server);
            (resolve_server_name(server, discovery), tool.to_owned())
        }
        Agent::Codex => {
            model = text(raw, "model");
            let (server, tool) = split_prefixed(tool_name);
            (resolve_server_name(&server, discovery), tool.to_owned())
        }
        // Grok Build CLI writes `<server>__<tool>`, without the `mcp__` of Claude.
        Agent::Grok => {
            let (server, tool) = tool_name.rsplit_once("__").unwrap_or(("", tool_name));
            (resolve_server_name(server, discovery), tool.to_owned())
        }
        Agent::Cursor => {
            model = text(raw, "model");
            cwd = raw
                .get("workspace_roots")
                .and_then(|roots| roots.get(0))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let tool = tool_name.strip_prefix("MCP:").unwrap_or(tool_name);
            (server_of_tool(tool, discovery), tool.to_owned())
        }
        Agent::VsCode => split_vscode(tool_name, discovery),
        Agent::Copilot => split_copilot(tool_name, discovery),
        Agent::Vibe => split_vibe(tool_name, &cwd, discovery),
        Agent::Kiro => {
            let name = split_mcp_tool_name(tool_name, discovery);
            (name.server, name.tool)
        }
        // How Junie names an MCP tool is unverified, so the whole name is the tool.
        Agent::Junie => (String::new(), tool_name.to_owned()),
    };
    let mut input = raw.get("tool_input");
    // Grok wraps the arguments with the call's name: `{"tool_name", "tool_input"}`.
    if payload.agent == Agent::Grok
        && input
            .and_then(|wrapper| wrapper.get("tool_name"))
            .and_then(Value::as_str)
            == Some(tool_name)
    {
        input = input.and_then(|wrapper| wrapper.get("tool_input"));
    }
    let input = match input {
        Some(Value::Object(input)) => input.clone(),
        _ => Map::new(),
    };
    let mut activity = McpActivity::new(
        discovery.user.clone(),
        tool,
        server,
        payload.agent.name(),
        model,
        cwd,
        input,
    );
    activity.timestamp = Some(at);
    activity
}

fn text<'a>(raw: &'a Value, key: &str) -> &'a str {
    raw.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// `mcp__{server}__{tool}`, split as Claude Code and Codex write it: the server
/// may hold `__`, the tool may not.
fn split_prefixed(tool_name: &str) -> (String, &str) {
    let parts: Vec<&str> = tool_name.split("__").collect();
    let server = parts.get(1..parts.len() - 1).unwrap_or_default().join("__");
    (server, parts[parts.len() - 1])
}

/// Cursor names only the tool: its server is the last discovered one that has a
/// tool of that name.
fn server_of_tool(tool: &str, discovery: &AiDiscovery) -> String {
    discovery
        .servers
        .iter()
        .rfind(|server| server.tools.iter().any(|known| known.name == tool))
        .map_or_else(String::new, |server| server.name.clone())
}

/// The server of the last configuration, of `agent` if given, whose name
/// `mangle` turns into `mangled`.
fn server_of_mangled<'a>(
    discovery: &'a AiDiscovery,
    agent: Option<&str>,
    mangle: fn(&str) -> String,
    mangled: &str,
) -> Option<&'a str> {
    discovery
        .servers
        .iter()
        .flat_map(|server| server.configurations.iter().map(move |c| (server, c)))
        .filter(|(_, configuration)| agent.is_none_or(|agent| configuration.agent == agent))
        .rfind(|(_, configuration)| mangle(&configuration.name) == mangled)
        .map(|(server, _)| server.name.as_str())
}

/// VS Code writes `mcp_{server}_{tool}`, with each run of characters other than
/// an ASCII letter, a digit or `-` in the server name turned into one `_`, in
/// lower case and cut to 13 characters.
fn mangle_vscode(name: &str) -> String {
    let mut mangled = String::new();
    for character in name.chars() {
        if character.is_ascii_alphanumeric() || character == '-' {
            mangled.push(character.to_ascii_lowercase());
        } else if !mangled.ends_with('_') {
            mangled.push('_');
        }
    }
    mangled.chars().take(13).collect()
}

/// VS Code's `_lookup_server_name()`: the longest prefix that is the mangled name
/// of a configuration of any agent names the server. Without one, the server is
/// left empty and the whole name is the tool, for GitGuardian to split.
fn split_vscode(tool_name: &str, discovery: &AiDiscovery) -> (String, String) {
    let parts: Vec<&str> = tool_name.split('_').skip(1).collect();
    (1..parts.len())
        .find_map(|cut| {
            let (head, tail) = parts.split_at(parts.len() - cut);
            let server = server_of_mangled(discovery, None, mangle_vscode, &head.join("_"))?;
            Some((server.to_owned(), tail.join("_")))
        })
        .unwrap_or_else(|| (String::new(), tool_name.to_owned()))
}

/// Copilot CLI writes `{server}-{tool}`, with the server name in lower case and
/// each character that is not a letter, a digit or `_` turned into `-`.
///
/// shortcut: Python then IDNA-encodes the name, which only changes a name with
/// characters outside ASCII; such a server falls back to the split below.
/// Encode it too if a Copilot server name outside ASCII shows up.
fn mangle_copilot(name: &str) -> String {
    name.to_lowercase()
        .chars()
        .map(|character| {
            if character.is_alphanumeric() || character == '_' {
                character
            } else {
                '-'
            }
        })
        .collect()
}

/// Copilot's `_lookup_server_name()`: the longest prefix that is the mangled name
/// of a Copilot configuration names the server, after the empty prefix, which
/// Python checks first. Without one, the last part is the tool.
fn split_copilot(tool_name: &str, discovery: &AiDiscovery) -> (String, String) {
    let parts: Vec<&str> = tool_name.split('-').collect();
    let agent = Some(Agent::Copilot.name());
    (0..parts.len())
        .find_map(|cut| {
            let (head, tail) = match cut {
                0 => (&parts[..0], &parts[..]),
                _ => parts.split_at(parts.len() - cut),
            };
            let mangled = head.join("-").to_lowercase();
            let server = server_of_mangled(discovery, agent, mangle_copilot, &mangled)?;
            Some((server.to_owned(), tail.join("-")))
        })
        .unwrap_or_else(|| match parts.split_last() {
            Some((tool, head)) => (head.join("-"), (*tool).to_owned()),
            None => (String::new(), String::new()),
        })
}

/// Vibe's `parse_mcp_activity()`: Vibe writes `{server}_{tool}`. The longest
/// discovered Vibe configuration whose name prefixes the tool name names the
/// server; else the server configured for Vibe, which discovery may not list
/// yet; else the server is empty and the whole name is the tool.
fn split_vibe(tool_name: &str, cwd: &str, discovery: &AiDiscovery) -> (String, String) {
    let discovered = discovery
        .servers
        .iter()
        .flat_map(|server| server.configurations.iter().map(move |c| (server, c)))
        .filter(|(_, configuration)| configuration.agent == Agent::Vibe.name())
        .filter(|(_, configuration)| tool_name.starts_with(&format!("{}_", configuration.name)))
        .max_by(|(a_server, a), (b_server, b)| {
            (a.name.chars().count(), &a.name, &a_server.name).cmp(&(
                b.name.chars().count(),
                &b.name,
                &b_server.name,
            ))
        });
    if let Some((server, configuration)) = discovered {
        let tool = &tool_name[configuration.name.len() + 1..];
        let server = if server.name.is_empty() {
            &configuration.name
        } else {
            &server.name
        };
        return (server.clone(), tool.to_owned());
    }
    vibe::match_mcp_tool_name(tool_name, cwd)
        .unwrap_or_else(|| (String::new(), tool_name.to_owned()))
}

#[cfg(test)]
mod tests {
    use gitguardian_api::models::ai_discovery::UserInfo;
    use gitguardian_api::models::ai_discovery::mcp_configuration::McpConfiguration;
    use gitguardian_api::models::ai_discovery::mcp_server::{McpServer, McpTool};
    use gitguardian_api::models::ai_discovery::scope::McpScope;
    use gitguardian_api::models::ai_discovery::transport::McpTransport;
    use serde_json::json;
    use yare::parameterized;

    use super::*;

    /// A discovery whose servers are `(server, configuration, agent)`, each with
    /// the tool `run_query`.
    fn discovery(servers: &[(&str, &str, &str)]) -> AiDiscovery {
        let mut discovery = AiDiscovery::new(UserInfo::new("host", "user", "id"), 0.5);
        discovery.servers = servers
            .iter()
            .map(|(name, configuration, agent)| {
                let mut server = McpServer::new(*name);
                server.configurations.push(McpConfiguration::new(
                    *configuration,
                    *agent,
                    McpScope::User,
                    McpTransport::Stdio,
                ));
                server.tools.push(McpTool {
                    name: "run_query".to_owned(),
                    description: None,
                    arguments: None,
                });
                server
            })
            .collect();
        discovery
    }

    fn payload(agent: Agent, raw: Value) -> Payload {
        Payload {
            event_type: EventType::PreToolUse,
            tool: Some(Tool::Mcp),
            content: String::new(),
            identifier: String::new(),
            agent,
            cwd: String::new(),
            raw,
            read_range: None,
        }
    }

    fn split(agent: Agent, tool_name: &str, servers: &[(&str, &str, &str)]) -> (String, String) {
        let raw = json!({"tool_name": tool_name, "cwd": "/tmp"});
        let activity = activity(
            &payload(agent, raw),
            &discovery(servers),
            Utc::now().fixed_offset(),
        );
        (activity.server, activity.tool)
    }

    /// GIVEN the MCP tool name an agent writes, and the discovered servers
    /// WHEN the activity is parsed
    /// THEN the server and the tool are split as each agent's
    /// `parse_mcp_activity()` splits them
    #[parameterized(
        claude_mangled = { Agent::Claude, "mcp__my_server__run", &[("my.server", "my.server", "claude-code")], "my.server", "run" },
        claude_server_with_underscores = { Agent::Claude, "mcp__a__b__tool_name", &[], "a__b", "tool_name" },
        claude_ai_connector = { Agent::Claude, "mcp__claude_ai_Linear__get_issue", &[], "Linear", "get_issue" },
        codex = { Agent::Codex, "mcp__my_server__run", &[("my.server", "my.server", "codex")], "my.server", "run" },
        grok = { Agent::Grok, "github__create_issue", &[], "github", "create_issue" },
        cursor_known_tool = { Agent::Cursor, "MCP:run_query", &[("my-db-server", "db", "cursor")], "my-db-server", "run_query" },
        cursor_unknown_tool = { Agent::Cursor, "MCP:unknown", &[], "", "unknown" },
        vscode_long_name = { Agent::VsCode, "mcp_verylongserve_tool_name", &[("identified", "VeryLongServerName", "vscode")], "identified", "tool_name" },
        vscode_widest_prefix = { Agent::VsCode, "mcp_foo_bar_tool_name", &[("server1", "foo", "vscode"), ("server2", "foo_bar", "cursor")], "server2", "tool_name" },
        vscode_unknown = { Agent::VsCode, "mcp_unknown_tool_name", &[], "", "mcp_unknown_tool_name" },
        vscode_empty = { Agent::VsCode, "", &[], "", "" },
        copilot_spaces = { Agent::Copilot, "Server-MCP-With-Spaces-tool_name", &[("identified", "Server MCP With Spaces", "copilot")], "identified", "tool_name" },
        copilot_widest_prefix = { Agent::Copilot, "foo-bar-tool-name", &[("server1", "foo", "copilot"), ("server2", "foo-bar", "copilot")], "server2", "tool-name" },
        copilot_other_agent = { Agent::Copilot, "foo-tool", &[("server1", "foo", "vscode")], "foo", "tool" },
        copilot_unknown = { Agent::Copilot, "unknown-server-tool_name", &[], "unknown-server", "tool_name" },
        vibe = { Agent::Vibe, "my_server_run_query", &[("My Server", "my_server", "vibe"), ("Other", "my", "vibe")], "My Server", "run_query" },
        kiro_cli = { Agent::Kiro, "@probe-time/get_current_time", &[("probe-time", "probe-time", "kiro")], "probe-time", "get_current_time" },
        kiro_ide = { Agent::Kiro, "mcp_probe_time_get_current_time", &[("probe-time", "probe-time", "kiro")], "probe-time", "get_current_time" },
        junie = { Agent::Junie, "github/create_issue", &[], "", "github/create_issue" },
    )]
    fn each_agent_splits_its_tool_name(
        agent: Agent,
        tool_name: &str,
        servers: &[(&str, &str, &str)],
        server: &str,
        tool: &str,
    ) {
        assert_eq!(
            split(agent, tool_name, servers),
            (server.to_owned(), tool.to_owned())
        );
    }

    /// GIVEN a Cursor and a Codex MCP tool call
    /// WHEN the activity is parsed
    /// THEN Cursor's cwd is its first workspace root, the model is reported, and
    /// the input is the tool input
    #[test]
    fn the_activity_carries_the_context_of_the_call() {
        let discovery = discovery(&[]);
        let at = DateTime::parse_from_rfc3339("2026-12-22T10:59:59+00:00").expect("time");
        let cursor = activity(
            &payload(
                Agent::Cursor,
                json!({
                    "tool_name": "MCP:run_query",
                    "model": "gpt-4",
                    "workspace_roots": ["/home/user/proj"],
                    "tool_input": {"sql": "SELECT 1"},
                }),
            ),
            &discovery,
            at,
        );
        assert_eq!(
            (
                cursor.agent.as_str(),
                cursor.model.as_str(),
                cursor.cwd.as_str()
            ),
            ("cursor", "gpt-4", "/home/user/proj")
        );
        assert_eq!(Value::Object(cursor.input), json!({"sql": "SELECT 1"}));
        assert_eq!(cursor.user, discovery.user);
        assert_eq!(cursor.timestamp, Some(at));

        let claude = activity(
            &payload(
                Agent::Claude,
                json!({"tool_name": "mcp__s__t", "model": "opus", "cwd": "/repo"}),
            ),
            &discovery,
            at,
        );
        assert_eq!((claude.model.as_str(), claude.cwd.as_str()), ("", "/repo"));

        let grok = activity(
            &payload(
                Agent::Grok,
                json!({"tool_name": "echo__lookup",
                       "tool_input": {"tool_name": "echo__lookup", "tool_input": {"text": "abc"}}}),
            ),
            &discovery,
            at,
        );
        assert_eq!(Value::Object(grok.input), json!({"text": "abc"}));
    }
}
