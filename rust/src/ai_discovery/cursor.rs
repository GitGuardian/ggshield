//! What Cursor configures: `mcp.json`, its plugins and extensions, and the
//! capabilities it recorded for each server.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use gitguardian_api::models::ai_discovery::mcp_server::{
    McpArgument, McpPrompt, McpResource, McpServer, McpTool,
};
use gitguardian_api::models::ai_discovery::scope::McpScope;
use gitguardian_api::models::ai_discovery::transport::McpTransport;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value};
use tracing::warn;

use crate::ai_agent::{Agent, editor_user_data_dir};
use crate::ai_discovery::agent_files::{block_user_configurations, workspace_project_directories};
use crate::ai_discovery::configuration::{
    BlockContext, Configuration, Order, load_file, matching_files, parse_servers_block, subfolders,
    text,
};

/// The configurations of the user: the servers of `~/.cursor/mcp.json`, of the
/// installed plugins and of the installed extensions.
pub fn user_configurations(home: &Path) -> Vec<Configuration> {
    let mut configurations = block_user_configurations(Agent::Cursor, home);
    let plugins = Agent::Cursor.config_folder(home).join("plugins");
    for owner in subfolders(&plugins.join("cache")) {
        for plugin in subfolders(&owner) {
            for install_dir in subfolders(&plugin) {
                configurations.extend(plugin_configurations(&install_dir));
            }
        }
    }
    for install_dir in subfolders(&plugins.join("local")) {
        configurations.extend(plugin_configurations(&install_dir));
    }
    configurations.extend(extension_configurations(home));
    configurations
}

/// The servers of the plugin installed in `install_dir`: those of its
/// `mcp.json` or `.mcp.json`, else those of the `mcpServers` key of its
/// manifest.
fn plugin_configurations(install_dir: &Path) -> Vec<Configuration> {
    let context = BlockContext::new(Agent::Cursor, McpScope::User, None);
    for file_name in ["mcp.json", ".mcp.json"] {
        if let Some(mut mcp_data) = load_file(&install_dir.join(file_name)) {
            if !mcp_data.contains_key("mcpServers") && !mcp_data.contains_key("servers") {
                mcp_data = Map::from_iter([("mcpServers".to_owned(), Value::Object(mcp_data))]);
            }
            return parse_servers_block(&mcp_data, &context);
        }
    }
    let manifest = load_file(&install_dir.join(".cursor-plugin").join("plugin.json"));
    match manifest
        .as_ref()
        .and_then(|manifest| manifest.get("mcpServers"))
    {
        Some(inline) if !inline.is_null() => {
            let block = Map::from_iter([("mcpServers".to_owned(), inline.clone())]);
            let context = BlockContext {
                base_dir: Some(install_dir),
                ..context
            };
            parse_servers_block(&block, &context)
        }
        _ => Vec::new(),
    }
}

/// The servers that the installed extensions provide, from the
/// `contributes.mcpServerDefinitionProviders` of their `package.json`. Only the
/// name of each is known, the label of its provider up to a parenthesis, else
/// its ID.
fn extension_configurations(home: &Path) -> Vec<Configuration> {
    let folder = Agent::Cursor.config_folder(home);
    let mut configurations = Vec::new();
    for package_path in matching_files(&folder, "extensions/*/package.json", Order::Listed) {
        let Some(package) = load_file(&package_path) else {
            continue;
        };
        let providers = package
            .get("contributes")
            .and_then(|contributes| contributes.get("mcpServerDefinitionProviders"));
        let Some(Value::Array(providers)) = providers else {
            continue;
        };
        for provider in providers {
            let name = [provider.get("label"), provider.get("id")]
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .find(|name| !name.is_empty());
            let Some(name) = name else {
                continue;
            };
            let name = name.split('(').next().unwrap_or_default().trim();
            configurations.push(Configuration::new(
                name,
                Agent::Cursor,
                McpScope::User,
                McpTransport::Stdio,
            ));
        }
    }
    configurations
}

/// The projects of the workspace records in `~/.config/Cursor/User`, on every
/// operating system.
pub fn project_directories(home: &Path) -> Vec<PathBuf> {
    workspace_project_directories(&home.join(".config").join("Cursor").join("User"))
}

/// The state database of Cursor, in its user data folder.
pub fn state_database(home: &Path) -> PathBuf {
    editor_user_data_dir(home, "Cursor")
        .join("globalStorage")
        .join("state.vscdb")
}

/// The email of the account that Cursor is signed in with, from
/// `cursorAuth/cachedEmail` in its state database.
pub fn subscription_email(home: &Path) -> Option<String> {
    let database = state_database(home);
    if !database.is_file() {
        return None;
    }
    let connection = Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .inspect_err(|error| {
            warn!(
                "Cursor: could not open state database {}: {error}",
                database.display()
            )
        })
        .ok()?;
    let bytes: Vec<u8> = connection
        .query_row(
            "SELECT CAST(value AS BLOB) FROM ItemTable WHERE key = 'cursorAuth/cachedEmail' \
             AND typeof(value) IN ('text', 'blob')",
            [],
            |row| row.get(0),
        )
        .ok()?;
    let value = String::from_utf8_lossy(&bytes);
    // Some values of the table are bare strings, others JSON strings.
    let email = value.trim_matches('"');
    if email.is_empty() {
        None
    } else {
        Some(email.to_owned())
    }
}

/// The tools, resources and prompts that Cursor recorded for a server.
pub struct Capabilities {
    /// The tools of the server, with their arguments.
    pub tools: Vec<McpTool>,
    /// The resources of the server.
    pub resources: Vec<McpResource>,
    /// The prompts of the server.
    pub prompts: Vec<McpPrompt>,
}

/// The capabilities that Cursor recorded for `server`, under the first of its
/// Cursor names that has any. Cursor keeps them in
/// `~/.cursor/projects/<project>/mcps/<server>/` for each project it ran the
/// server in. A folder with a `STATUS.md` belongs to a server that was not
/// connected, and is skipped.
pub fn discover_capabilities(home: &Path, server: &McpServer) -> Option<Capabilities> {
    let names: BTreeSet<&str> = server
        .configurations
        .iter()
        .filter(|configuration| configuration.agent == Agent::Cursor.name())
        .map(|configuration| configuration.name.as_str())
        .collect();
    let folder = Agent::Cursor.config_folder(home);
    for name in names {
        let Some(metadata_folder) = metadata_folder(&folder, name) else {
            continue;
        };
        if metadata_folder.join("STATUS.md").exists() {
            continue;
        }
        let capabilities = Capabilities {
            tools: capability_objects(&metadata_folder, "tools", "name")
                .iter()
                .map(tool)
                .collect(),
            resources: capability_objects(&metadata_folder, "resources", "uri")
                .iter()
                .map(resource)
                .collect(),
            prompts: capability_objects(&metadata_folder, "prompts", "name")
                .iter()
                .map(prompt)
                .collect(),
        };
        if !(capabilities.tools.is_empty()
            && capabilities.resources.is_empty()
            && capabilities.prompts.is_empty())
        {
            return Some(capabilities);
        }
    }
    None
}

/// The metadata folder of the server that Cursor names `name`: the first
/// `projects/*/mcps/*<name>/` whose `SERVER_METADATA.json` names it.
fn metadata_folder(cursor_folder: &Path, name: &str) -> Option<PathBuf> {
    let projects = cursor_folder.join("projects");
    for project in subfolders(&projects) {
        for server_folder in subfolders(&project.join("mcps")) {
            let folder_name = server_folder.file_name()?.to_string_lossy().into_owned();
            if !folder_name.ends_with(name) {
                continue;
            }
            let metadata = load_file(&server_folder.join("SERVER_METADATA.json"));
            let server_name = metadata
                .as_ref()
                .and_then(|metadata| metadata.get("serverName"))
                .and_then(Value::as_str);
            if let Some(server_name) = server_name
                && server_name
                    .strip_prefix("extension-")
                    .unwrap_or(server_name)
                    == name
            {
                return Some(server_folder);
            }
        }
    }
    None
}

/// The objects of the JSON files of `folder/kind/` that hold the key
/// `required`.
fn capability_objects(folder: &Path, kind: &str, required: &str) -> Vec<Map<String, Value>> {
    matching_files(folder, &format!("{kind}/*.json"), Order::Listed)
        .iter()
        .filter_map(|file| load_file(file))
        .filter(|object| object.contains_key(required))
        .collect()
}

/// The text of `key` in `object` as `text` gives it: empty when the key is
/// missing, `None` when its value is `null`.
fn text_or_empty(object: &Map<String, Value>, key: &str) -> Option<String> {
    match object.get(key) {
        None => Some(String::new()),
        Some(value) => text(value),
    }
}

/// The text of `key` in `object` as `text` gives it, or an empty text. The API
/// model has no place for a missing or `null` name.
fn required_text(object: &Map<String, Value>, key: &str) -> String {
    object.get(key).and_then(text).unwrap_or_default()
}

fn tool(object: &Map<String, Value>) -> McpTool {
    McpTool {
        name: required_text(object, "name"),
        description: text_or_empty(object, "description"),
        arguments: tool_arguments(object.get("arguments")),
    }
}

fn resource(object: &Map<String, Value>) -> McpResource {
    McpResource {
        uri: required_text(object, "uri"),
        name: text_or_empty(object, "name"),
        description: text_or_empty(object, "description"),
        mime_type: text_or_empty(object, "mimeType"),
    }
}

fn prompt(object: &Map<String, Value>) -> McpPrompt {
    McpPrompt {
        name: required_text(object, "name"),
        description: text_or_empty(object, "description"),
    }
}

/// The arguments of a tool, from the JSON schema of its arguments: an object
/// with `properties` and `required`. `None` without any.
fn tool_arguments(schema: Option<&Value>) -> Option<Vec<McpArgument>> {
    let schema = schema?.as_object()?;
    let properties = schema.get("properties")?.as_object()?;
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut arguments = Vec::new();
    for (name, property) in properties {
        let Value::Object(property) = property else {
            continue;
        };
        arguments.push(McpArgument {
            name: name.clone(),
            // The API model has no place for a `null` type, which Python sends.
            argument_type: property
                .get("type")
                .and_then(text)
                .unwrap_or_else(|| "string".to_owned()),
            description: property.get("description").and_then(text),
            required: required.contains(&name.as_str()),
        });
    }
    if arguments.is_empty() {
        None
    } else {
        Some(arguments)
    }
}
