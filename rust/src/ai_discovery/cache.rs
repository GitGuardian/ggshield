//! The discovery cache file, which the AI hook reads.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use gg_fs::locations::{Dir, Locations};
use gg_fs::{create_dir_all, read_to_string, write};
use gitguardian_api::models::ai_discovery::AiDiscovery;
use gitguardian_api::models::ai_discovery::mcp_configuration::McpConfiguration;
use gitguardian_api::models::ai_discovery::mcp_server::McpServer;
use gitguardian_api::models::ai_discovery::scope::McpScope;
use tracing::warn;

use crate::utils::ascii_json::to_ascii_json;

/// The name of the discovery cache file in the cache directory of ggshield.
const CACHE_FILE_NAME: &str = "ai_discovery.json";

/// How long a discovery stays fresh. The AI hook reads it on every MCP tool
/// call, and the configuration files it lists change over days.
const TTL: Duration = Duration::from_secs(3600);

/// The wall clock and the modification time of a file come from different
/// clocks, so a file just written can seem slightly in the future.
const MTIME_SKEW_TOLERANCE: Duration = Duration::from_secs(5);

/// Writes `discovery` to `ai_discovery.json` in the cache directory of
/// ggshield, as JSON indented by 4 spaces with the characters outside ASCII
/// escaped, as Python writes it. The Python AI hook reads the file with the
/// encoding of the system, which on Windows cannot decode every UTF-8
/// character. The file is replaced at once, so a reader never sees it half
/// written. A file that cannot be written is logged and left as it is.
///
/// Panics if `discovery` cannot be serialized, which its model does not allow.
pub fn save_cache(discovery: &AiDiscovery) {
    let directory = match Locations::current().dir(Dir::Cache) {
        Ok(directory) => directory,
        Err(error) => {
            warn!("no discovery cache is written: {error}");
            return;
        }
    };
    let text = to_ascii_json(discovery, b"    ");
    let path = directory.join(CACHE_FILE_NAME);
    if let Err(error) = create_dir_all(&directory).and_then(|()| write(&path, text)) {
        warn!(
            "cannot write the discovery cache {}: {error}",
            path.display()
        );
    }
}

fn cache_path() -> Option<PathBuf> {
    Locations::current()
        .dir(Dir::Cache)
        .ok()
        .map(|directory| directory.join(CACHE_FILE_NAME))
}

/// The discovery in the cache, or `None` when there is none or it cannot be read.
pub fn load_cache() -> Option<AiDiscovery> {
    serde_json::from_str(&read_to_string(cache_path()?).ok()?).ok()
}

/// Whether the cache was written or touched less than an hour ago.
pub fn is_cache_fresh() -> bool {
    let modified = cache_path().and_then(|path| path.metadata().ok()?.modified().ok());
    modified.is_some_and(|modified| is_fresh(modified, SystemTime::now()))
}

fn is_fresh(modified: SystemTime, now: SystemTime) -> bool {
    match now.duration_since(modified) {
        Ok(age) => age < TTL,
        Err(ahead) => ahead.duration() <= MTIME_SKEW_TOLERANCE,
    }
}

/// Makes the cache fresh again without rewriting it.
pub fn touch_cache() {
    let Some(path) = cache_path() else {
        return;
    };
    let touched = std::fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(SystemTime::now()));
    if let Err(error) = touched {
        warn!(
            "cannot touch the discovery cache {}: {error}",
            path.display()
        );
    }
}

/// What tells two configurations of a discovery apart.
type ConfigurationKey<'a> = (&'a str, &'a McpScope, Option<&'a str>, &'a str);

fn key(configuration: &McpConfiguration) -> ConfigurationKey<'_> {
    (
        &configuration.agent,
        &configuration.scope,
        configuration.project.as_deref(),
        &configuration.name,
    )
}

fn configurations_by_key(
    discovery: &AiDiscovery,
) -> HashMap<ConfigurationKey<'_>, &McpConfiguration> {
    discovery
        .servers
        .iter()
        .flat_map(|server| &server.configurations)
        .map(|configuration| (key(configuration), configuration))
        .collect()
}

/// Whether `current` reports something that `cached` does not: another user,
/// another hook state, another configuration, or a capability that none of the
/// servers GitGuardian merged its configurations into has. `cached` holds the
/// servers as GitGuardian named and merged them, so they are matched by their
/// configurations, not by their names.
pub fn has_changed_from(current: &AiDiscovery, cached: &AiDiscovery) -> bool {
    if current.user != cached.user || current.agents != cached.agents {
        return true;
    }
    if configurations_by_key(current) != configurations_by_key(cached) {
        return true;
    }
    let cached_servers: HashMap<ConfigurationKey<'_>, &McpServer> = cached
        .servers
        .iter()
        .flat_map(|server| {
            server
                .configurations
                .iter()
                .map(move |configuration| (key(configuration), server))
        })
        .collect();
    current.servers.iter().any(|server| {
        if server.tools.is_empty() && server.resources.is_empty() && server.prompts.is_empty() {
            return false;
        }
        let candidates: HashMap<&str, &McpServer> = server
            .configurations
            .iter()
            .filter_map(|configuration| cached_servers.get(&key(configuration)))
            .map(|candidate| (candidate.name.as_str(), *candidate))
            .collect();
        candidates
            .values()
            .all(|candidate| has_capabilities_unknown_to(server, candidate))
    })
}

fn has_capabilities_unknown_to(server: &McpServer, other: &McpServer) -> bool {
    server
        .tools
        .iter()
        .any(|tool| !other.tools.iter().any(|known| known.name == tool.name))
        || server.resources.iter().any(|resource| {
            !other
                .resources
                .iter()
                .any(|known| known.uri == resource.uri)
        })
        || server
            .prompts
            .iter()
            .any(|prompt| !other.prompts.iter().any(|known| known.name == prompt.name))
}

#[cfg(test)]
mod tests {
    use gitguardian_api::models::ai_discovery::UserInfo;
    use gitguardian_api::models::ai_discovery::mcp_server::McpTool;
    use gitguardian_api::models::ai_discovery::transport::McpTransport;
    use yare::parameterized;

    use super::*;

    /// A server `name` whose one configuration, for Cursor, is `configuration`.
    fn server(name: &str, configuration: &str, tools: &[&str]) -> McpServer {
        let mut server = McpServer::new(name);
        server.configurations.push(McpConfiguration::new(
            configuration,
            "cursor",
            McpScope::User,
            McpTransport::Stdio,
        ));
        server.tools = tools
            .iter()
            .map(|name| McpTool {
                name: (*name).to_owned(),
                description: None,
                arguments: None,
            })
            .collect();
        server
    }

    fn discovery(servers: Vec<McpServer>) -> AiDiscovery {
        let mut discovery = AiDiscovery::new(UserInfo::new("host", "user", "id"), 0.5);
        discovery.servers = servers;
        discovery
    }

    /// GIVEN modification times around now
    /// WHEN the freshness of the cache is checked
    /// THEN it is fresh for an hour, and up to 5 seconds in the future
    #[parameterized(
        just_written = { 0, 0, true },
        almost_an_hour = { 3599, 0, true },
        an_hour = { 3600, 0, false },
        slightly_ahead = { 0, 5, true },
        clock_jump = { 0, 6, false },
    )]
    fn a_cache_is_fresh_for_an_hour(age_secs: u64, ahead_secs: u64, fresh: bool) {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let modified = now - Duration::from_secs(age_secs) + Duration::from_secs(ahead_secs);
        assert_eq!(is_fresh(modified, now), fresh);
    }

    /// GIVEN a cached discovery whose server GitGuardian renamed
    /// WHEN a new discovery finds the same configuration
    /// THEN it has changed only if it finds a tool the renamed server lacks
    #[parameterized(
        same_tool = { &["get_repo"], false },
        no_tool = { &[], false },
        new_tool = { &["delete_repo"], true },
    )]
    fn a_discovery_changes_with_an_unknown_capability(tools: &[&str], changed: bool) {
        let cached = discovery(vec![server("GitHub", "github", &["get_repo"])]);
        let current = discovery(vec![server("github", "github", tools)]);
        assert_eq!(has_changed_from(&current, &cached), changed);
    }

    /// GIVEN a cached discovery
    /// WHEN a new discovery differs in its duration, its user or its configurations
    /// THEN only the user and the configurations make it a change
    #[test]
    fn a_discovery_changes_with_its_user_or_configurations() {
        let cached = discovery(vec![server("GitHub", "github", &[])]);

        let mut other_duration = cached.clone();
        other_duration.discovery_duration = 2.0;
        assert!(!has_changed_from(&other_duration, &cached));

        let mut other_user = cached.clone();
        other_user.user.user_email = Some("dev@example.com".to_owned());
        assert!(has_changed_from(&other_user, &cached));

        let more = discovery(vec![
            server("GitHub", "github", &[]),
            server("sentry", "sentry", &[]),
        ]);
        assert!(has_changed_from(&more, &cached));
    }
}
