//! What Claude Code configures: `~/.claude.json`, its plugins and its claude.ai
//! connectors.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use gg_fs::paths::canonicalize;
use gitguardian_api::models::ai_discovery::AiDiscovery;
use gitguardian_api::models::ai_discovery::scope::McpScope;
use gitguardian_api::models::ai_discovery::transport::McpTransport;
use serde_json::{Map, Value};

use crate::ai_agent::Agent;
use crate::ai_discovery::agent_files::user_mcp_file;
use crate::ai_discovery::configuration::{
    BlockContext, Configuration, load_file, load_jsonl_file, parse_servers_block,
};

/// The prefix of the names that Claude Code gives the claude.ai connectors.
const CLAUDE_AI_PREFIX: &str = "claude.ai ";

/// The configurations of the user: the servers of `~/.claude.json`, for every
/// project and for each project it lists, those of the installed plugins, and
/// the claude.ai connectors.
pub fn user_configurations(home: &Path) -> Vec<Configuration> {
    let claude_json = load_file(&user_mcp_file(Agent::ClaudeCode, home));
    let mut configurations = claude_json_configurations(claude_json.as_ref());
    configurations.extend(plugin_configurations(home));
    configurations.extend(claude_ai_configurations(home, claude_json.as_ref()));
    configurations
}

/// The servers of `~/.claude.json`, for every project and for each project it
/// lists. The servers of a project there belong to the user, in that project.
fn claude_json_configurations(data: Option<&Map<String, Value>>) -> Vec<Configuration> {
    let Some(data) = data.filter(|data| !data.is_empty()) else {
        return Vec::new();
    };
    let context = BlockContext::new(Agent::ClaudeCode, McpScope::User, None);
    let mut configurations = parse_servers_block(data, &context);
    let Some(Value::Object(projects)) = data.get("projects") else {
        return configurations;
    };
    for (project, project_data) in projects {
        if let Value::Object(project_data) = project_data {
            let project = PathBuf::from(project);
            let context = BlockContext::new(Agent::ClaudeCode, McpScope::User, Some(&project));
            configurations.extend(parse_servers_block(project_data, &context));
        }
    }
    configurations
}

/// The servers of the plugins that `~/.claude/plugins/installed_plugins.json`
/// lists.
fn plugin_configurations(home: &Path) -> Vec<Configuration> {
    let installed = Agent::ClaudeCode
        .config_folder(home)
        .join("plugins")
        .join("installed_plugins.json");
    let Some(data) = load_file(&installed) else {
        return Vec::new();
    };
    let Some(Value::Object(plugins)) = data.get("plugins") else {
        return Vec::new();
    };
    let mut configurations = Vec::new();
    for installations in plugins.values() {
        let Value::Array(installations) = installations else {
            continue;
        };
        for installation in installations {
            if let Value::Object(installation) = installation {
                configurations.extend(installation_configurations(installation));
            }
        }
    }
    configurations
}

/// The servers of one installation of a plugin: those of `.mcp.json` in its
/// folder, else those of the `mcpServers` key of its manifest.
fn installation_configurations(installation: &Map<String, Value>) -> Vec<Configuration> {
    let Some(Value::String(install_path)) = installation.get("installPath") else {
        return Vec::new();
    };
    let install_dir = PathBuf::from(install_path);
    let scope = match installation.get("scope").and_then(Value::as_str) {
        Some("project") => McpScope::Project,
        _ => McpScope::User,
    };
    let project = installation
        .get("projectPath")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let context = BlockContext::new(Agent::ClaudeCode, scope, project.as_deref());

    if let Some(mut mcp_data) = load_file(&install_dir.join(".mcp.json")) {
        if !mcp_data.contains_key("mcpServers") && !mcp_data.contains_key("servers") {
            mcp_data = Map::from_iter([("mcpServers".to_owned(), Value::Object(mcp_data))]);
        }
        return parse_servers_block(&mcp_data, &context);
    }
    let manifest = load_file(&install_dir.join(".claude-plugin").join("plugin.json"));
    match manifest
        .as_ref()
        .and_then(|manifest| manifest.get("mcpServers"))
    {
        Some(inline) if !inline.is_null() => {
            let block = Map::from_iter([("mcpServers".to_owned(), inline.clone())]);
            let context = BlockContext {
                base_dir: Some(&install_dir),
                ..context
            };
            parse_servers_block(&block, &context)
        }
        _ => Vec::new(),
    }
}

/// The claude.ai connectors of the user, by name: those of
/// `claudeAiMcpEverConnected` in `~/.claude.json` and those of
/// `~/.claude/mcp-needs-auth-cache.json`. Only their names are known. As in
/// Python, `claudeAiMcpEverConnected` gives the items of a list, the keys of an
/// object or the characters of a text.
fn claude_ai_configurations(
    home: &Path,
    claude_json: Option<&Map<String, Value>>,
) -> Vec<Configuration> {
    let mut names = BTreeSet::new();
    match claude_json.and_then(|data| data.get("claudeAiMcpEverConnected")) {
        Some(Value::Array(connected)) => {
            for name in connected {
                if let Some(name) = name.as_str() {
                    names.insert(connector_name(name));
                }
            }
        }
        Some(Value::Object(connected)) => {
            names.extend(connected.keys().map(|name| connector_name(name)));
        }
        Some(Value::String(connected)) => {
            names.extend(connected.chars().map(String::from));
        }
        _ => {}
    }
    let auth_cache = Agent::ClaudeCode
        .config_folder(home)
        .join("mcp-needs-auth-cache.json");
    if let Some(auth_cache) = load_file(&auth_cache) {
        names.extend(auth_cache.keys().map(|name| connector_name(name)));
    }
    let mut configurations = Vec::new();
    for name in names {
        let mut configuration =
            Configuration::new(&name, Agent::ClaudeCode, McpScope::User, McpTransport::Http);
        configuration.model.url = Some("claude.ai".to_owned());
        configuration.display_name = Some(name);
        configurations.push(configuration);
    }
    configurations
}

/// The name of a claude.ai connector, without the `claude.ai ` prefix.
fn connector_name(name: &str) -> String {
    name.strip_prefix(CLAUDE_AI_PREFIX)
        .unwrap_or(name)
        .to_owned()
}

/// The projects of `~/.claude/history.jsonl` that exist, resolved.
pub fn project_directories(home: &Path) -> Vec<PathBuf> {
    let history = Agent::ClaudeCode.config_folder(home).join("history.jsonl");
    let mut projects = BTreeSet::new();
    for line in load_jsonl_file(&history) {
        if let Some(Value::String(project)) = line.get("project") {
            projects.insert(PathBuf::from(project));
        }
    }
    projects
        .into_iter()
        .filter(|project| project.is_dir())
        .filter_map(|project| canonicalize(project).ok())
        .collect()
}

/// The email of the claude.ai account that Claude Code is signed in with, from
/// `oauthAccount.emailAddress` in `~/.claude.json`.
pub fn subscription_email(home: &Path) -> Option<String> {
    let data = load_file(&user_mcp_file(Agent::ClaudeCode, home))?;
    let email = data.get("oauthAccount")?.get("emailAddress")?.as_str()?;
    if email.is_empty() {
        None
    } else {
        Some(email.to_owned())
    }
}

/// The name of the server whose configuration Claude Code names `name` in its
/// tool names, else `name`.
pub fn resolve_server_name(name: &str, discovery: &AiDiscovery) -> String {
    for server in &discovery.servers {
        for configuration in &server.configurations {
            if mangle_server_name(&configuration.name) == name {
                return server.name.clone();
            }
        }
    }
    name.to_owned()
}

/// A server name as Claude Code writes it in tool names: every character other
/// than an ASCII letter, a digit or `-` becomes `_`.
pub fn mangle_server_name(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' {
                character
            } else {
                '_'
            }
        })
        .collect()
}
