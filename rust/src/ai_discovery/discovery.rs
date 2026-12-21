//! The discovery of the agents and of the servers they configure.

use std::collections::BTreeSet;
use std::env::current_dir;
use std::path::{Path, PathBuf};
use std::time::Instant;

use gg_fs::paths::canonicalize;
use gitguardian_api::models::ai_discovery::mcp_server::McpServer;
use gitguardian_api::models::ai_discovery::{AgentInfo, AiDiscovery};
use indexmap::IndexMap;

use crate::ai_agent::{Agent, HookState, hook_command};
use crate::ai_discovery::agent_files::{block_project_configurations, block_user_configurations};
use crate::ai_discovery::configuration::Configuration;
use crate::ai_discovery::cursor::discover_capabilities;
use crate::ai_discovery::user::user_info;
use crate::ai_discovery::{claude_code, codex, cursor, junie, kiro, vibe, vscode};
use crate::git::Git;

/// Discovers the agents installed for the user of `home`, the MCP servers they
/// configure for the user and for each known project, and the capabilities
/// that Cursor recorded for these servers.
///
/// Only the agents installed on the machine are reported, with their
/// configurations.
pub fn discover(home: &Path, git: &Git) -> AiDiscovery {
    let start = Instant::now();
    // The Python command does not discover the Grok Build CLI, and both report
    // the same agents.
    let present: Vec<Agent> = Agent::ALL
        .into_iter()
        .filter(|agent| *agent != Agent::Grok && agent.is_present(home))
        .collect();

    let mut projects = BTreeSet::new();
    if let Some(current) = current_dir()
        .ok()
        .and_then(|directory| canonicalize(&directory).ok())
    {
        projects.insert(current);
    }
    for agent in &present {
        projects.extend(project_directories(*agent, home));
    }

    let mut configurations = Vec::new();
    for agent in &present {
        configurations.extend(user_configurations(*agent, home));
        for project in &projects {
            configurations.extend(project_configurations(*agent, project));
        }
    }

    let command = hook_command().ok();
    let mut agents = Vec::new();
    for agent in &present {
        let status = agent.hook_file_status(home, command.as_ref());
        let mut info = AgentInfo::new(agent.name(), status.state == HookState::Configured);
        info.hooks_command = status.command;
        info.subscription_email = subscription_email(*agent, home);
        agents.push(info);
    }

    let mut servers = merge_configurations(configurations);
    if present.contains(&Agent::Cursor) {
        for server in &mut servers {
            if let Some(capabilities) = discover_capabilities(home, server) {
                server.tools = capabilities.tools;
                server.resources = capabilities.resources;
                server.prompts = capabilities.prompts;
            }
        }
    }

    let mut discovery = AiDiscovery::new(user_info(git), 0.0);
    discovery.servers = servers;
    discovery.agents = agents;
    discovery.discovery_duration = start.elapsed().as_secs_f64();
    discovery
}

/// The servers of `configurations`, one for each name, in the order in which
/// the names first appear. The display name of a server is the first one its
/// configurations give.
fn merge_configurations(configurations: Vec<Configuration>) -> Vec<McpServer> {
    let mut by_name: IndexMap<String, Vec<Configuration>> = IndexMap::new();
    for configuration in configurations {
        by_name
            .entry(configuration.model.name.clone())
            .or_default()
            .push(configuration);
    }
    by_name
        .into_iter()
        .map(|(name, configurations)| {
            let mut server = McpServer::new(name);
            server.display_name = configurations
                .iter()
                .find_map(|configuration| {
                    configuration
                        .display_name
                        .as_deref()
                        .filter(|name| !name.is_empty())
                })
                .map(str::to_owned);
            server.configurations = configurations
                .into_iter()
                .map(|configuration| configuration.model)
                .collect();
            server
        })
        .collect()
}

/// The configurations that `agent` applies to every project of the user of
/// `home`.
fn user_configurations(agent: Agent, home: &Path) -> Vec<Configuration> {
    match agent {
        Agent::ClaudeCode => claude_code::user_configurations(home),
        Agent::Codex => codex::user_configurations(home),
        Agent::Copilot | Agent::Vscode => vscode::user_configurations(agent, home),
        Agent::Cursor => cursor::user_configurations(home),
        Agent::Grok => Vec::new(),
        Agent::Junie => block_user_configurations(agent, home),
        Agent::Kiro => kiro::user_configurations(home),
        Agent::Vibe => vibe::user_configurations(home),
    }
}

/// The configurations of `agent` in the project `directory`.
fn project_configurations(agent: Agent, directory: &Path) -> Vec<Configuration> {
    match agent {
        Agent::Codex => codex::project_configurations(directory),
        Agent::Vibe => vibe::project_configurations(directory),
        Agent::Grok => Vec::new(),
        _ => block_project_configurations(agent, directory),
    }
}

/// The projects that `agent` worked in, as its own records give them.
fn project_directories(agent: Agent, home: &Path) -> Vec<PathBuf> {
    match agent {
        Agent::ClaudeCode => claude_code::project_directories(home),
        Agent::Codex => codex::project_directories(home),
        Agent::Copilot | Agent::Vscode => vscode::project_directories(agent, home),
        Agent::Cursor => cursor::project_directories(home),
        Agent::Grok => Vec::new(),
        Agent::Junie => junie::project_directories(home),
        Agent::Kiro => kiro::project_directories(home),
        Agent::Vibe => vibe::project_directories(home),
    }
}

/// The email of the account that `agent` is signed in with, for the agents
/// that record it.
fn subscription_email(agent: Agent, home: &Path) -> Option<String> {
    match agent {
        Agent::ClaudeCode => claude_code::subscription_email(home),
        Agent::Codex => codex::subscription_email(home),
        Agent::Cursor => cursor::subscription_email(home),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use gitguardian_api::models::ai_discovery::scope::McpScope;
    use gitguardian_api::models::ai_discovery::transport::McpTransport;

    use super::*;

    fn configuration(name: &str, agent: Agent, display_name: Option<&str>) -> Configuration {
        let mut configuration =
            Configuration::new(name, agent, McpScope::User, McpTransport::Stdio);
        configuration.display_name = display_name.map(str::to_owned);
        configuration
    }

    /// GIVEN configurations of two servers, one named by two agents
    /// WHEN they are merged
    /// THEN there is one server per name, in order of first appearance, with
    /// the first display name its configurations give.
    #[test]
    fn configurations_merge_by_name() {
        let servers = merge_configurations(vec![
            configuration("github", Agent::ClaudeCode, None),
            configuration("docs", Agent::Cursor, None),
            configuration("github", Agent::Cursor, Some("GitHub")),
        ]);

        let names: Vec<_> = servers.iter().map(|server| server.name.as_str()).collect();
        assert_eq!(names, ["github", "docs"]);
        assert_eq!(servers[0].display_name.as_deref(), Some("GitHub"));
        assert_eq!(
            servers[0].configurations.len(),
            2,
            "github keeps the configurations of both agents"
        );
        assert_eq!(servers[1].display_name, None);
    }
}
