//! What Kiro configures: `settings/mcp.json`, with the servers of its powers.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use gitguardian_api::models::ai_discovery::AiDiscovery;
use gitguardian_api::models::ai_discovery::scope::McpScope;
use serde_json::Value;

use crate::ai_agent::{Agent, editor_user_data_dir};
use crate::ai_discovery::agent_files::{
    block_user_configurations, user_mcp_file, workspace_project_directories,
};
use crate::ai_discovery::configuration::{
    BlockContext, Configuration, load_file, parse_servers_block,
};

/// The prefix of the MCP tool names of the Kiro IDE. The CLI writes `@`.
const MCP_PREFIX: &str = "mcp_";

/// The configurations of the user: the servers of `~/.kiro/settings/mcp.json`,
/// then those that its `powers` key brings, as one servers block, else as one
/// block for each power.
pub fn user_configurations(home: &Path) -> Vec<Configuration> {
    let mut configurations = block_user_configurations(Agent::Kiro, home);
    let Some(data) = load_file(&user_mcp_file(Agent::Kiro, home)) else {
        return configurations;
    };
    let Some(Value::Object(powers)) = data.get("powers") else {
        return configurations;
    };
    let context = BlockContext::new(Agent::Kiro, McpScope::User, None);
    let powers_block = parse_servers_block(powers, &context);
    if !powers_block.is_empty() {
        configurations.extend(powers_block);
        return configurations;
    }
    for power in powers.values() {
        if let Value::Object(power) = power {
            configurations.extend(parse_servers_block(power, &context));
        }
    }
    configurations
}

/// The projects of the workspace records of the Kiro IDE.
pub fn project_directories(home: &Path) -> Vec<PathBuf> {
    workspace_project_directories(&editor_user_data_dir(home, "Kiro"))
}

/// Whether `tool_name` is one of the two spellings of an MCP tool of Kiro:
/// `@{server}/{tool}` for the CLI, `mcp_{server}_{tool}` for the IDE.
pub fn is_mcp_tool_name(tool_name: &str) -> bool {
    tool_name.starts_with('@') || tool_name.starts_with(MCP_PREFIX)
}

/// An MCP tool name of Kiro, split into its server and its tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolName {
    /// The name of the server, empty when it is unknown.
    pub server: String,
    /// The name of the tool.
    pub tool: String,
}

impl McpToolName {
    fn new(server: &str, tool: &str) -> Self {
        Self {
            server: server.to_owned(),
            tool: tool.to_owned(),
        }
    }
}

/// The server and the tool of an MCP tool name of Kiro. The IDE replaces each
/// character of the server name other than a letter or a digit with `_`, so
/// only a configured server name tells the server and the tool apart, the
/// longest first. Without one, the server is empty and the tool is the whole
/// name.
pub fn split_mcp_tool_name(tool_name: &str, discovery: &AiDiscovery) -> McpToolName {
    if let Some(rest) = tool_name.strip_prefix('@') {
        let (server, tool) = rest.split_once('/').unwrap_or((rest, ""));
        return McpToolName::new(server, tool);
    }
    if let Some(rest) = tool_name.strip_prefix(MCP_PREFIX) {
        let names: BTreeSet<&str> = discovery
            .servers
            .iter()
            .flat_map(|server| &server.configurations)
            .filter(|configuration| configuration.agent == Agent::Kiro.name())
            .map(|configuration| configuration.name.as_str())
            .collect();
        let mut names: Vec<&str> = names.into_iter().collect();
        names.sort_by_key(|name| Reverse(name.chars().count()));
        for name in names {
            let prefix = format!("{}_", mangle_server_name(name));
            if let Some(tool) = rest.strip_prefix(&prefix) {
                return McpToolName::new(name, tool);
            }
        }
    }
    McpToolName::new("", tool_name)
}

/// A server name as the Kiro IDE writes it in tool names.
fn mangle_server_name(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_alphanumeric() {
                character
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use gitguardian_api::models::ai_discovery::UserInfo;
    use gitguardian_api::models::ai_discovery::mcp_configuration::McpConfiguration;
    use gitguardian_api::models::ai_discovery::mcp_server::McpServer;
    use gitguardian_api::models::ai_discovery::transport::McpTransport;
    use yare::parameterized;

    use super::*;

    fn discovery(names: &[&str]) -> AiDiscovery {
        let mut discovery = AiDiscovery::new(UserInfo::new("host", "user", "id"), 0.0);
        for name in names {
            let mut server = McpServer::new(*name);
            server.configurations.push(McpConfiguration::new(
                *name,
                "kiro",
                McpScope::User,
                McpTransport::Stdio,
            ));
            discovery.servers.push(server);
        }
        discovery
    }

    /// GIVEN MCP tool names of the Kiro CLI and IDE, and configured servers
    /// WHEN they are split
    /// THEN the CLI name splits at the slash, the IDE name at the longest
    /// configured server, and an unknown IDE server leaves the whole name as
    /// the tool.
    #[parameterized(
        cli = { "@github/get_repo", "github", "get_repo" },
        ide = { "mcp_github_get_repo", "github", "get_repo" },
        ide_longest = { "mcp_git_hub_x", "git hub", "x" },
        ide_unknown = { "mcp_other_tool", "", "mcp_other_tool" },
    )]
    fn splits_mcp_tool_names(name: &str, server: &str, tool: &str) {
        let discovery = discovery(&["git", "github", "git hub"]);

        let split = split_mcp_tool_name(name, &discovery);

        assert_eq!(split, McpToolName::new(server, tool));
    }
}
