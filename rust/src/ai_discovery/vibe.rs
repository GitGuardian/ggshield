//! What Mistral Vibe configures: the `mcp_servers` list of its `config.toml`.

use std::path::{Path, PathBuf};

use gg_fs::paths::canonicalize;
use gitguardian_api::models::ai_discovery::scope::McpScope;
use gitguardian_api::models::ai_discovery::transport::McpTransport;
use serde_json::{Map, Value};

use crate::ai_agent::Agent;
use crate::ai_discovery::agent_files::{project_mcp_file, user_mcp_file};
use crate::ai_discovery::configuration::{Configuration, load_file, text, text_map, texts};
use crate::ai_discovery::python_text::python_path;
use crate::utils::expand_tilde;

/// The configurations of the user, from the Vibe config folder.
pub fn user_configurations(home: &Path) -> Vec<Configuration> {
    match load_file(&user_mcp_file(Agent::Vibe, home)) {
        Some(data) if !data.is_empty() => parse_mcp_servers(&data, McpScope::User, None),
        _ => Vec::new(),
    }
}

/// The configurations of the project `directory`, from its `.vibe/config.toml`.
pub fn project_configurations(directory: &Path) -> Vec<Configuration> {
    match load_file(&project_mcp_file(Agent::Vibe, directory)) {
        Some(data) if !data.is_empty() => {
            parse_mcp_servers(&data, McpScope::Project, Some(directory))
        }
        _ => Vec::new(),
    }
}

/// The configurations of the `mcp_servers` list of a Vibe config file. Each
/// server has a name. A server with a URL, or the `http` or `streamable-http`
/// transport, is an HTTP server, any other a stdio server. `command` may be the
/// whole command line as a list.
fn parse_mcp_servers(
    data: &Map<String, Value>,
    scope: McpScope,
    project: Option<&Path>,
) -> Vec<Configuration> {
    let Some(Value::Array(servers)) = data.get("mcp_servers") else {
        return Vec::new();
    };
    let mut configurations = Vec::new();
    for entry in servers {
        let Some(Value::String(name)) = entry.get("name") else {
            continue;
        };
        let transport_name = entry
            .get("transport")
            .and_then(Value::as_str)
            .unwrap_or("stdio");
        let is_http =
            matches!(transport_name, "http" | "streamable-http") || entry.get("url").is_some();
        let transport = if is_http {
            McpTransport::Http
        } else {
            McpTransport::Stdio
        };
        let auth_headers = entry.get("auth").and_then(|auth| auth.get("headers"));
        let headers = entry.get("headers").or(auth_headers);
        let mut args = entry.get("args").map(texts).unwrap_or_default();
        let command = match entry.get("command") {
            Some(Value::Array(command_line)) => {
                let command = command_line.first().and_then(text);
                let rest = command_line.iter().skip(1).filter_map(text);
                args = rest.chain(args).collect();
                command
            }
            command => command.and_then(text),
        };
        let mut configuration = Configuration::new(name, Agent::Vibe, scope.clone(), transport);
        configuration.model.project = project.map(python_path);
        configuration.model.command = command;
        configuration.model.args = args;
        configuration.model.env = entry.get("env").map(text_map).unwrap_or_default();
        configuration.model.url = entry.get("url").and_then(text);
        configuration.model.headers = headers.map(text_map).unwrap_or_default();
        configurations.push(configuration);
    }
    configurations
}

/// The trusted folders of `trusted_folders.toml` that exist, resolved.
pub fn project_directories(home: &Path) -> Vec<PathBuf> {
    let trusted = Agent::Vibe.config_folder(home).join("trusted_folders.toml");
    let Some(data) = load_file(&trusted) else {
        return Vec::new();
    };
    let Some(Value::Array(folders)) = data.get("trusted") else {
        return Vec::new();
    };
    folders
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|folder| canonicalize(expand_tilde(Path::new(folder), home)).ok())
        .filter(|folder| folder.is_dir())
        .collect()
}
