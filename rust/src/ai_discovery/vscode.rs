//! What VS Code and Copilot CLI configure. Copilot CLI reads its servers as VS
//! Code does, from its own folder, and adds those of its plugins and the
//! GitHub MCP server.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use gitguardian_api::models::ai_discovery::scope::McpScope;
use gitguardian_api::models::ai_discovery::transport::McpTransport;
use serde_json::Value;

use crate::ai_agent::Agent;
use crate::ai_discovery::agent_files::{
    block_project_configurations, block_user_configurations, workspace_project_directories,
};
use crate::ai_discovery::configuration::{
    Configuration, Order, load_file, matching_files, subfolders,
};

/// The URL of the GitHub MCP server that Copilot CLI always has.
const COPILOT_GITHUB_SERVER_URL: &str = "https://api.individual.githubcopilot.com/mcp/readonly";

/// The configurations of the user of `agent`, VS Code or Copilot CLI: the
/// servers of its user MCP file, named as its MCP gallery manifests name them.
/// Copilot CLI adds those of its plugins and the GitHub MCP server.
pub fn user_configurations(agent: Agent, home: &Path) -> Vec<Configuration> {
    let mut configurations = block_user_configurations(agent, home);
    let display_names = gallery_display_names(&agent.config_folder(home));
    for configuration in &mut configurations {
        if let Some(display_name) = display_names.get(&configuration.model.name) {
            configuration.display_name = Some(display_name.clone());
        }
    }
    if agent == Agent::Copilot {
        configurations.extend(copilot_plugin_configurations(home));
        let mut github = Configuration::new(
            "github-mcp-server",
            agent,
            McpScope::User,
            McpTransport::Http,
        );
        github.model.url = Some(COPILOT_GITHUB_SERVER_URL.to_owned());
        configurations.push(github);
    }
    configurations
}

/// The display names of the servers installed from the MCP gallery, by server
/// name, from `mcp/*/manifest.json` in `folder`.
fn gallery_display_names(folder: &Path) -> HashMap<String, String> {
    let mut names = HashMap::new();
    for file in matching_files(folder, "mcp/*/manifest.json", Order::Listed) {
        let Some(data) = load_file(&file) else {
            continue;
        };
        let name = data.get("name").and_then(Value::as_str).unwrap_or_default();
        if let Some(display_name) = data.get("displayName").and_then(Value::as_str)
            && !display_name.is_empty()
        {
            names.insert(name.to_owned(), display_name.to_owned());
        }
    }
    names
}

/// The servers of the plugins of Copilot CLI, in
/// `~/.copilot/installed-plugins/<marketplace>/<plugin>/.mcp.json`. They belong
/// to the user.
fn copilot_plugin_configurations(home: &Path) -> Vec<Configuration> {
    let plugins = Agent::Copilot.config_folder(home).join("installed-plugins");
    let mut configurations = Vec::new();
    for marketplace in subfolders(&plugins) {
        for plugin in subfolders(&marketplace) {
            for mut configuration in block_project_configurations(Agent::Copilot, &plugin) {
                configuration.model.scope = McpScope::User;
                configuration.model.project = None;
                configurations.push(configuration);
            }
        }
    }
    configurations
}

/// The projects of the workspace records of `agent`, VS Code or Copilot CLI, in
/// its own folder.
pub fn project_directories(agent: Agent, home: &Path) -> Vec<PathBuf> {
    workspace_project_directories(&agent.config_folder(home))
}
