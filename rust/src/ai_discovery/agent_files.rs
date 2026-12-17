//! The MCP settings files of the agents, and how most agents read them.

use std::path::{Path, PathBuf};

use gg_fs::paths::canonicalize;
use gitguardian_api::models::ai_discovery::scope::McpScope;
use serde_json::Value;

use crate::ai_agent::Agent;
use crate::ai_discovery::configuration::{
    BlockContext, Configuration, Order, load_file, matching_files, parse_servers_block,
};

/// The file in which the user of `home` configures the MCP servers of `agent`
/// for every project.
pub fn user_mcp_file(agent: Agent, home: &Path) -> PathBuf {
    let folder = agent.config_folder(home);
    match agent {
        Agent::ClaudeCode => home.join(".claude.json"),
        Agent::Codex | Agent::Vibe => folder.join("config.toml"),
        Agent::Copilot => folder.join("mcp-config.json"),
        Agent::Cursor | Agent::Vscode => folder.join("mcp.json"),
        Agent::Junie => folder.join("mcp").join("mcp.json"),
        Agent::Kiro => folder.join("settings").join("mcp.json"),
    }
}

/// The file in which the project `directory` configures the MCP servers of
/// `agent`.
pub fn project_mcp_file(agent: Agent, directory: &Path) -> PathBuf {
    match agent {
        Agent::ClaudeCode | Agent::Copilot => directory.join(".mcp.json"),
        Agent::Codex => directory.join(".codex").join("config.toml"),
        Agent::Cursor => directory.join(".cursor").join("mcp.json"),
        Agent::Junie => directory.join(".junie").join("mcp").join("mcp.json"),
        Agent::Kiro => directory.join(".kiro").join("settings").join("mcp.json"),
        Agent::Vibe => directory.join(".vibe").join("config.toml"),
        Agent::Vscode => directory.join(".vscode").join("mcp.json"),
    }
}

/// The configurations of the servers block of the user MCP file of `agent`.
/// An empty file has none.
pub fn block_user_configurations(agent: Agent, home: &Path) -> Vec<Configuration> {
    match load_file(&user_mcp_file(agent, home)) {
        Some(data) if !data.is_empty() => {
            parse_servers_block(&data, &BlockContext::new(agent, McpScope::User, None))
        }
        _ => Vec::new(),
    }
}

/// The configurations of the servers block of the MCP file of `agent` in the
/// project `directory`. An empty file has none.
pub fn block_project_configurations(agent: Agent, directory: &Path) -> Vec<Configuration> {
    match load_file(&project_mcp_file(agent, directory)) {
        Some(data) if !data.is_empty() => parse_servers_block(
            &data,
            &BlockContext::new(agent, McpScope::Project, Some(directory)),
        ),
        _ => Vec::new(),
    }
}

/// The projects of a VS Code-family editor whose user data folder is `folder`:
/// the existing folders that its workspace records name, resolved.
pub fn workspace_project_directories(folder: &Path) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    for file in matching_files(folder, "workspaceStorage/*/workspace.json", Order::Listed) {
        let Some(data) = load_file(&file) else {
            continue;
        };
        let Some(Value::String(uri)) = data.get("folder") else {
            continue;
        };
        let path = PathBuf::from(uri.strip_prefix("file://").unwrap_or(uri));
        if let Ok(path) = canonicalize(&path)
            && path.is_dir()
        {
            directories.push(path);
        }
    }
    directories
}
