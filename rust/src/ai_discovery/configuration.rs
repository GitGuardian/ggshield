//! MCP server configurations as the settings files of the agents write them.

use std::collections::BTreeMap;
use std::fs::{File, read_dir, read_to_string};
use std::io::{BufRead, BufReader};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use gg_fs::{WalkOptions, walk_with};
use gitguardian_api::models::ai_discovery::mcp_configuration::McpConfiguration;
use gitguardian_api::models::ai_discovery::scope::McpScope;
use gitguardian_api::models::ai_discovery::transport::McpTransport;
use serde_json::{Map, Value};

use crate::ai_agent::Agent;
use crate::ai_discovery::python_text::{python_path, python_str};

/// The keys under which a settings file lists its MCP servers, in the order in
/// which they are looked up.
const SERVERS_KEYS: [&str; 3] = ["mcpServers", "servers", "mcp_servers"];

/// An MCP server configuration found in a settings file, with the name to show
/// for its server when the file gives one.
#[derive(Debug, Clone, PartialEq)]
pub struct Configuration {
    /// The configuration as the API receives it.
    pub model: McpConfiguration,
    /// The name to show for the server, such as the display name of a plugin.
    pub display_name: Option<String>,
}

impl Configuration {
    /// Returns a configuration of `agent` that has only a name, a scope and a
    /// transport.
    pub fn new(name: &str, agent: Agent, scope: McpScope, transport: McpTransport) -> Self {
        Self {
            model: McpConfiguration::new(name, agent.name(), scope, transport),
            display_name: None,
        }
    }
}

/// Where the configurations of one servers block apply, and how to read them.
#[derive(Debug, Clone)]
pub struct BlockContext<'file> {
    /// The agent that reads the block.
    pub agent: Agent,
    /// The scope of the configurations.
    pub scope: McpScope,
    /// The project of the configurations, if they belong to one.
    pub project: Option<&'file Path>,
    /// The name to show for the servers of the block, such as the display name
    /// of a plugin.
    pub display_name: Option<&'file str>,
    /// The folder that a relative path to a servers file starts from. Without
    /// one, such a path is ignored.
    pub base_dir: Option<&'file Path>,
}

impl<'file> BlockContext<'file> {
    /// Returns the context of the configurations of `agent` with `scope`, in
    /// `project` if any, without display name or base folder.
    pub fn new(agent: Agent, scope: McpScope, project: Option<&'file Path>) -> Self {
        Self {
            agent,
            scope,
            project,
            display_name: None,
            base_dir: None,
        }
    }
}

/// Returns the JSON object of the settings file at `path`, or `None` if the
/// file does not exist, cannot be read or parsed, or holds no object. A file
/// named `*.toml` is read as TOML, any other as JSON.
pub fn load_file(path: &Path) -> Option<Map<String, Value>> {
    let text = read_to_string(path).ok()?;
    if path
        .extension()
        .is_some_and(|extension| extension == "toml")
    {
        toml::from_str(&text).ok()
    } else {
        match serde_json::from_str(&text).ok()? {
            Value::Object(object) => Some(object),
            _ => None,
        }
    }
}

/// Returns the JSON object of each line of the JSON Lines file at `path`. Lines
/// that are not JSON objects are skipped, and a file that cannot be read has
/// none.
pub fn load_jsonl_file(path: &Path) -> Vec<Map<String, Value>> {
    let Ok(text) = read_to_string(path) else {
        return Vec::new();
    };
    let mut objects = Vec::new();
    for line in text.lines() {
        if let Ok(Value::Object(object)) = serde_json::from_str(line) {
            objects.push(object);
        }
    }
    objects
}

/// Calls `f` with the JSON object of each line of the JSON Lines file at
/// `path`, until `f` breaks. Lines that are not JSON objects are skipped, and a
/// file that cannot be read has none.
pub fn for_each_jsonl_object(
    path: &Path,
    mut f: impl FnMut(Map<String, Value>) -> ControlFlow<()>,
) -> ControlFlow<()> {
    for_each_line(path, |line| match serde_json::from_slice(line) {
        Ok(Value::Object(object)) => f(object),
        _ => ControlFlow::Continue(()),
    })
}

/// Calls `f` with each line of the file at `path`, without its `\n` or `\r\n`,
/// until `f` breaks. Only one line is in memory at a time. A file that cannot
/// be read has no lines, and a read error ends them.
pub fn for_each_line(path: &Path, mut f: impl FnMut(&[u8]) -> ControlFlow<()>) -> ControlFlow<()> {
    let Ok(file) = File::open(path) else {
        return ControlFlow::Continue(());
    };
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return ControlFlow::Continue(()),
            Ok(_) => {}
        }
        if line.last() == Some(&b'\n') {
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
        }
        f(&line)?;
    }
}

/// Returns the configurations of the servers block of `data`: the value of its
/// first key among `mcpServers`, `servers` and `mcp_servers`. The block maps
/// names to servers, or is a list of such maps, or the path of a file that
/// holds one.
pub fn parse_servers_block(
    data: &Map<String, Value>,
    context: &BlockContext,
) -> Vec<Configuration> {
    match servers_value(data) {
        Some(servers) => parse_servers(servers, context, Nesting::TopLevel),
        None => Vec::new(),
    }
}

/// Where a servers block is: a list of blocks holds no further list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nesting {
    TopLevel,
    InList,
}

/// The configurations of the value of a servers block: a map of servers, a
/// list of blocks, or the path of a file that holds a block.
fn parse_servers(servers: &Value, context: &BlockContext, nesting: Nesting) -> Vec<Configuration> {
    match servers {
        Value::String(location) => {
            let mut path = PathBuf::from(location);
            if !path.is_absolute() {
                let Some(base_dir) = context.base_dir else {
                    return Vec::new();
                };
                path = base_dir.join(path);
            }
            let Some(loaded) = load_file(&path) else {
                return Vec::new();
            };
            match servers_value(&loaded) {
                Some(Value::Object(servers)) => server_configurations(servers, context),
                Some(_) => Vec::new(),
                None => server_configurations(&loaded, context),
            }
        }
        Value::Array(list) => {
            if nesting == Nesting::InList {
                return Vec::new();
            }
            let mut configurations = Vec::new();
            for server in list {
                let servers = match server {
                    Value::Object(object) => servers_value(object).unwrap_or(server),
                    _ => server,
                };
                configurations.extend(parse_servers(servers, context, Nesting::InList));
            }
            configurations
        }
        Value::Object(servers) => server_configurations(servers, context),
        _ => Vec::new(),
    }
}

/// The configurations of the servers of a map of servers, by name.
fn server_configurations(
    servers: &Map<String, Value>,
    context: &BlockContext,
) -> Vec<Configuration> {
    let mut configurations = Vec::new();
    for (name, entry) in servers {
        if let Value::Object(entry) = entry {
            configurations.push(configuration(name, entry, context));
        }
    }
    configurations
}

/// The servers block of `data`, if it has one of the keys of a block.
fn servers_value(data: &Map<String, Value>) -> Option<&Value> {
    SERVERS_KEYS.iter().find_map(|key| data.get(*key))
}

/// The configuration of the server `name` of a servers block.
fn configuration(name: &str, entry: &Map<String, Value>, context: &BlockContext) -> Configuration {
    let transport = if entry.contains_key("url") {
        let declared = entry.get("transport").or_else(|| entry.get("type"));
        if declared.and_then(Value::as_str) == Some("sse") {
            McpTransport::Sse
        } else {
            McpTransport::Http
        }
    } else {
        McpTransport::Stdio
    };
    let mut model =
        McpConfiguration::new(name, context.agent.name(), context.scope.clone(), transport);
    model.project = context.project.map(python_path);
    model.command = entry.get("command").and_then(text);
    model.args = entry.get("args").map(texts).unwrap_or_default();
    model.env = entry.get("env").map(text_map).unwrap_or_default();
    model.url = entry.get("url").and_then(text);
    model.headers = entry.get("headers").map(text_map).unwrap_or_default();
    Configuration {
        model,
        display_name: context.display_name.map(str::to_owned),
    }
}

/// A value of a settings file as the API receives it in a text field: `None`
/// for `null`, else the text that Python's `str()` gives.
pub fn text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        value => Some(python_str(value)),
    }
}

/// The texts of the items of a list. The API model has no place for a `null`
/// item, which is left out.
pub fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|list| list.iter().filter_map(text).collect())
        .unwrap_or_default()
}

/// The texts of the values of an object, by key. The API model has no place
/// for a `null` value, which is left out.
pub fn text_map(value: &Value) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(object) = value.as_object() {
        for (key, value) in object {
            if let Some(value) = text(value) {
                map.insert(key.clone(), value);
            }
        }
    }
    map
}

/// The folders in `folder`, in the order in which the file system lists them.
/// A folder that cannot be read has none.
pub fn subfolders(folder: &Path) -> Vec<PathBuf> {
    let Ok(entries) = read_dir(folder) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect()
}

/// The files below `root` that match `pattern`, a path relative to `root` in
/// which `*` matches any part of one file name. Sorted by path, or in the order
/// in which the file system lists them.
pub fn matching_files(root: &Path, pattern: &str, order: Order) -> Vec<PathBuf> {
    if !root.is_dir() {
        return Vec::new();
    }
    let options = WalkOptions {
        follow_links: true,
        respect_gitignore: false,
        overrides: vec![pattern.to_owned()],
        max_depth: Some(pattern.split('/').count()),
        sorted: order == Order::Sorted,
        ..WalkOptions::default()
    };
    let Ok(walk) = walk_with(root, &options) else {
        return Vec::new();
    };
    walk.filter_map(Result::ok)
        .map(|entry| entry.path)
        .collect()
}

/// The order of the files of `matching_files`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Sorted by path, one file name after the other.
    Sorted,
    /// The order in which the file system lists the files.
    Listed,
}
