//! What Codex configures: `config.toml` and its plugins.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gitguardian_api::models::ai_discovery::scope::McpScope;
use serde_json::{Map, Value, from_slice};

use crate::ai_agent::Agent;
use crate::ai_discovery::agent_files::{
    block_project_configurations, block_user_configurations, user_mcp_file,
};
use crate::ai_discovery::configuration::{
    BlockContext, Configuration, load_file, parse_servers_block, subfolders,
};

/// The configurations of the user: the servers of `~/.codex/config.toml`, then
/// those of each plugin in `~/.codex/plugins/cache/<marketplace>/<plugin>/<hash>/`.
pub fn user_configurations(home: &Path) -> Vec<Configuration> {
    let mut configurations = block_user_configurations(Agent::Codex, home);
    let cache = Agent::Codex
        .config_folder(home)
        .join("plugins")
        .join("cache");
    for marketplace in subfolders(&cache) {
        for plugin in subfolders(&marketplace) {
            for plugin_dir in subfolders(&plugin) {
                configurations.extend(plugin_configurations(&plugin_dir, McpScope::User));
            }
        }
    }
    configurations
}

/// The configurations of the project `directory`: the servers of its
/// `.codex/config.toml`, then those of the project as a plugin.
pub fn project_configurations(directory: &Path) -> Vec<Configuration> {
    let mut configurations = block_project_configurations(Agent::Codex, directory);
    configurations.extend(plugin_configurations(directory, McpScope::Project));
    configurations
}

/// The servers of the plugin in `plugin_dir`. Its `.codex-plugin/package.json`
/// gives the display name and where the servers are, `.mcp.json` by default.
fn plugin_configurations(plugin_dir: &Path, scope: McpScope) -> Vec<Configuration> {
    let package = load_file(&plugin_dir.join(".codex-plugin").join("package.json"))
        .filter(|package| !package.is_empty());
    let (display_name, location) = match &package {
        Some(package) => (
            package
                .get("interface")
                .and_then(|interface| interface.get("displayName"))
                .and_then(Value::as_str),
            package
                .get("mcpServers")
                .cloned()
                .unwrap_or_else(|| Value::from(".mcp.json")),
        ),
        None => (None, Value::from(".mcp.json")),
    };
    let project = match scope {
        McpScope::Project => Some(plugin_dir),
        _ => None,
    };
    let context = BlockContext {
        display_name,
        base_dir: Some(plugin_dir),
        ..BlockContext::new(Agent::Codex, scope, project)
    };
    let block = Map::from_iter([("mcpServers".to_owned(), location)]);
    parse_servers_block(&block, &context)
}

/// The projects that `~/.codex/config.toml` lists, as written there.
pub fn project_directories(home: &Path) -> Vec<PathBuf> {
    let Some(data) = load_file(&user_mcp_file(Agent::Codex, home)) else {
        return Vec::new();
    };
    match data.get("projects") {
        Some(Value::Object(projects)) => projects.keys().map(PathBuf::from).collect(),
        _ => Vec::new(),
    }
}

/// The email of the ChatGPT account that Codex is signed in with: the `email`
/// claim of the ID token in `~/.codex/auth.json`. The token is not verified.
pub fn subscription_email(home: &Path) -> Option<String> {
    let auth = load_file(&Agent::Codex.config_folder(home).join("auth.json"))?;
    let token = auth.get("tokens")?.get("id_token")?.as_str()?;
    let email = token_claims(token)?.get("email")?.as_str()?.to_owned();
    if email.is_empty() { None } else { Some(email) }
}

/// The claims of the JSON Web Token `token`, without verifying it.
fn token_claims(token: &str) -> Option<Map<String, Value>> {
    let mut segments = token.split('.');
    let (Some(header), Some(payload), Some(_), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    let decode = |segment: &str| URL_SAFE_NO_PAD.decode(segment.trim_end_matches('=')).ok();
    from_slice::<Map<String, Value>>(&decode(header)?).ok()?;
    from_slice(&decode(payload)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GIVEN an ID token whose payload holds an email claim, and malformed
    /// tokens
    /// WHEN its claims are read
    /// THEN the email is found, and a malformed token has no claims.
    #[test]
    fn reads_the_claims_of_a_token() {
        let encode = |json: &str| URL_SAFE_NO_PAD.encode(json);
        let token = format!(
            "{}.{}.signature",
            encode(r#"{"alg":"RS256"}"#),
            encode(r#"{"email":"dev@example.com"}"#)
        );

        let claims = token_claims(&token).expect("claims");

        assert_eq!(claims.get("email"), Some(&Value::from("dev@example.com")));
        assert_eq!(token_claims("only.two"), None);
        assert_eq!(token_claims(&format!("x.{}.y", encode("{}"))), None);
    }
}
