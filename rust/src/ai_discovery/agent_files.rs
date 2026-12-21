//! The MCP settings files of the agents, and how most agents read them.

use std::path::{Path, PathBuf};

use gg_fs::paths::canonicalize;
use gitguardian_api::models::ai_discovery::scope::McpScope;
use serde_json::Value;
use url::Url;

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
        Agent::Grok => unreachable!("ai discover does not read the Grok Build CLI"),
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
        Agent::Grok => unreachable!("ai discover does not read the Grok Build CLI"),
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
        let path = file_uri_path(uri);
        if let Ok(path) = canonicalize(&path)
            && path.is_dir()
        {
            directories.push(path);
        }
    }
    directories
}

/// The path of a `file://` URI, as VS Code-family editors record the folders
/// they open: its `%XX` escapes decoded and, on Windows, its drive letter
/// read. A value that is not such a URI is read as a path, without its
/// `file://` prefix.
pub fn file_uri_path(uri: &str) -> PathBuf {
    Url::parse(uri)
        .ok()
        .filter(|url| url.scheme() == "file")
        .and_then(|url| url.to_file_path().ok())
        .unwrap_or_else(|| PathBuf::from(uri.strip_prefix("file://").unwrap_or(uri)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GIVEN file URIs with escaped characters, and values that are not file URIs
    /// WHEN they are read as paths
    /// THEN the escapes are decoded, and the other values are kept as paths.
    #[cfg(unix)]
    #[test]
    fn reads_file_uris_as_paths() {
        assert_eq!(
            file_uri_path("file:///home/me/my%20proj%C3%A9"),
            PathBuf::from("/home/me/my proj\u{e9}")
        );
        assert_eq!(
            file_uri_path("file:///home/me/proj"),
            PathBuf::from("/home/me/proj")
        );
        assert_eq!(
            file_uri_path("/home/me/proj"),
            PathBuf::from("/home/me/proj")
        );
        assert_eq!(
            file_uri_path("vscode-remote://ssh-remote%2Bhost/srv/app"),
            PathBuf::from("vscode-remote://ssh-remote%2Bhost/srv/app")
        );
    }

    /// GIVEN the file URI of a folder on a Windows drive, as VS Code writes it
    /// WHEN it is read as a path
    /// THEN it is the path on that drive.
    #[cfg(windows)]
    #[test]
    fn reads_a_windows_file_uri_as_a_drive_path() {
        assert_eq!(
            file_uri_path("file:///c%3A/Users/me/my%20proj"),
            PathBuf::from(r"C:\Users\me\my proj")
        );
    }
}
