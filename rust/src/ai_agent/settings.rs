//! Reading, merging and writing the hook settings file of an agent.

use std::io::{self, Write};
use std::mem::take;
use std::path::{Path, PathBuf};

use gg_fs::{
    DirOptions, Mode, WriteOptions, create_dir_all, create_dir_all_with, read, write_with,
};
use serde::Serialize;
use serde_json::ser::{CharEscape, Formatter, PrettyFormatter};
use serde_json::{Map, Serializer, Value, from_str};
use shlex::try_join;
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, TomlError};

use crate::ai_agent::agent::COMMAND_SLOT;
use crate::ai_agent::hook_command::{HookForm, command_executable, is_ggshield_executable};
use crate::ai_agent::{Agent, HookCommand, SettingsFormat};
use crate::dispatch::NATIVE_HOOK_ARGS;
use crate::error::{Cause, Error};

/// The byte order mark of UTF-8.
const UTF8_BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";

/// The hook settings file of an agent, as read from disk.
pub struct HookSettings {
    agent: Agent,
    path: PathBuf,
    content: Content,
}

/// The content of a settings file.
enum Content {
    Json(Map<String, Value>),
    /// A TOML file, which keeps its comments and layout. Its `hooks` are merged
    /// as JSON, then written back into the document.
    Toml(DocumentMut),
    /// The managed settings of an agent: a TOML file of the administrator whose
    /// `hooks` table has the layout of the JSON settings of the agent. The other
    /// keys keep their comments and layout.
    Managed(DocumentMut),
}

/// What an install did to the hook slots of a settings file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallationStats {
    /// Slots that now hold the hook command and did not before.
    pub added: usize,
    /// Slots that already held a ggshield command.
    pub already_present: usize,
    /// The ggshield command last found in the file, if any.
    pub command: Option<String>,
    /// The events whose slot runs a ggshield that exists.
    pub configured: Vec<String>,
    /// The events whose slot ran no ggshield, or one that no longer exists.
    pub missing: Vec<String>,
    /// The events whose slot another command holds, which the install left in
    /// place.
    pub foreign: Vec<String>,
}

/// A handler of a JSON settings file that runs ggshield.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgshieldHandler {
    /// The event of the handler, such as `PreToolUse`.
    pub event: String,
    /// The index of its group in the list of the event.
    pub group: usize,
    /// Its index in the handlers of the group.
    pub index: usize,
}

/// Why a settings file cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// The file is not valid JSON or TOML.
    #[error("{0}")]
    Parse(String),
    /// The file does not have the shape the hooks are merged into.
    #[error("{0}")]
    Update(String),
}

impl SettingsError {
    /// Returns the error of the settings file at `path`.
    pub fn into_error(self, path: &Path) -> Error {
        let path = path.to_path_buf();
        let error = match self {
            SettingsError::Parse(message) => AgentSettingsError::Parse { path, message },
            SettingsError::Update(message) => AgentSettingsError::Update { path, message },
        };
        Error::from(Cause::AgentSettings(error))
    }
}

/// Why the hook settings file of an AI agent cannot be used: the source of
/// `Cause::AgentSettings`.
#[derive(Debug, thiserror::Error)]
pub enum AgentSettingsError {
    /// The file is not valid JSON or TOML.
    #[error(
        "Failed to parse {}: {message}. Please fix or remove the file before installing hooks.",
        path.display()
    )]
    Parse { path: PathBuf, message: String },
    /// The file does not have the shape the hooks are merged into.
    #[error(
        "Failed to update {}: {message}. Please fix or remove the file before installing hooks.",
        path.display()
    )]
    Update { path: PathBuf, message: String },
    /// The file cannot be read or written.
    #[error("cannot use the AI hook settings")]
    File(#[source] gg_fs::Error),
    /// The folder of a managed settings file cannot be opened to every user.
    /// Windows has no modes to open.
    #[cfg_attr(not(unix), allow(dead_code))]
    #[error("cannot let every user read {}", path.display())]
    Folder {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl From<AgentSettingsError> for Error {
    fn from(error: AgentSettingsError) -> Self {
        Error::from(Cause::AgentSettings(error))
    }
}

impl HookSettings {
    /// Reads the settings file of `agent` at `path`. A missing file is empty
    /// settings.
    pub fn read(agent: Agent, path: &Path) -> Result<Self, Error> {
        let text = read_text(path)?;
        let content = match (agent.settings_format(), text) {
            (SettingsFormat::Json, None) => Content::Json(Map::new()),
            (SettingsFormat::Json, Some(text)) => {
                Content::Json(parse_json(&text).map_err(|error| error.into_error(path))?)
            }
            (SettingsFormat::Toml, None) => Content::Toml(DocumentMut::new()),
            (SettingsFormat::Toml, Some(text)) => Content::Toml(parse_toml(&text, path)?),
        };
        Ok(Self {
            agent,
            path: path.to_path_buf(),
            content,
        })
    }

    /// Reads the managed settings file of `agent` at `path`, a TOML file whose
    /// hooks the agent runs for every user. A missing file is empty settings.
    pub fn read_managed(agent: Agent, path: &Path) -> Result<Self, Error> {
        let document = match read_text(path)? {
            Some(text) => parse_toml(&text, path)?,
            None => DocumentMut::new(),
        };
        Ok(Self {
            agent,
            path: path.to_path_buf(),
            content: Content::Managed(document),
        })
    }

    /// Adds the hooks of the agent that run `command`, and keeps everything
    /// else. An outdated ggshield command is repointed at `command`. A slot that
    /// another command holds is left in place and listed in the stats. Panics if
    /// the template of the agent is not a JSON object, which is a bug.
    pub fn install(&mut self, command: &HookCommand) -> Result<InstallationStats, SettingsError> {
        let template = self.agent.settings_template();
        let template = template.as_object().expect("a template is an object");
        let mut merge = Merge {
            agent: self.agent,
            command,
            executable: if cfg!(windows) && self.agent.hook_exec_form_on_windows() {
                Some(command.executable().to_owned())
            } else {
                None
            },
            stats: InstallationStats::default(),
        };
        match &mut self.content {
            Content::Json(config) => merge.fill(config, template, "")?,
            Content::Toml(document) => {
                *document = merge.fill_toml(take(document), template)?;
            }
            Content::Managed(document) => merge.fill_managed(document, template)?,
        }
        Ok(merge.stats)
    }

    /// Removes the hook entries that run a ggshield command written by ggshield
    /// from a JSON settings file, and the groups and events they leave empty.
    /// Other entries stay. Returns whether anything was removed.
    pub fn remove_ggshield_hooks(&mut self) -> bool {
        let Content::Json(config) = &mut self.content else {
            return false;
        };
        let Some(Value::Object(events)) = config.get_mut("hooks") else {
            return false;
        };
        let mut changed = false;
        events.retain(|_, groups| {
            let Value::Array(groups) = groups else {
                return true;
            };
            groups.retain_mut(|group| {
                let Some(Value::Array(handlers)) = group.get_mut("hooks") else {
                    return true;
                };
                let count = handlers.len();
                handlers.retain(|handler| !is_ggshield_handler(handler));
                if handlers.len() == count {
                    return true;
                }
                changed = true;
                !handlers.is_empty()
            });
            !groups.is_empty()
        });
        changed
    }

    /// The handlers of a JSON settings file with events, such as `hooks.json` of
    /// Codex, whose command runs ggshield. A file of another layout has none.
    pub fn ggshield_handlers(&self) -> Vec<GgshieldHandler> {
        let Content::Json(config) = &self.content else {
            return Vec::new();
        };
        let Some(Value::Object(events)) = config.get("hooks") else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for (event, groups) in events {
            let Value::Array(groups) = groups else {
                continue;
            };
            for (group_index, group) in groups.iter().enumerate() {
                let Some(Value::Array(handlers)) = group.get("hooks") else {
                    continue;
                };
                for (index, handler) in handlers.iter().enumerate() {
                    if handler.as_object().is_some_and(holds_ggshield_command) {
                        found.push(GgshieldHandler {
                            event: event.clone(),
                            group: group_index,
                            index,
                        });
                    }
                }
            }
        }
        found
    }

    /// Writes the settings to the file, creating its folder. A new file gets
    /// the default permissions, and an existing file keeps its own.
    pub fn write(&self) -> Result<(), Error> {
        let text = match &self.content {
            Content::Json(config) => to_ascii_json(config, b"  ") + "\n",
            Content::Toml(document) => document.to_string(),
            Content::Managed(document) => return self.write_managed(document.clone()),
        };
        if let Some(parent) = self.path.parent() {
            create_dir_all(parent).map_err(AgentSettingsError::File)?;
        }
        write_with(&self.path, text, &WriteOptions::output()).map_err(AgentSettingsError::File)?;
        Ok(())
    }
}

impl HookSettings {
    /// Writes managed settings, with `[features] hooks = true` so that no setting
    /// of a user turns the hooks off. The file is replaced in one step, so that
    /// the agent never reads half of it, and every user can read it and its
    /// folder: the agent does not start for a user who cannot.
    fn write_managed(&self, mut document: DocumentMut) -> Result<(), Error> {
        pin_hooks_feature(&mut document).map_err(|error| error.into_error(&self.path))?;
        if let Some(parent) = self.path.parent() {
            let options = DirOptions {
                mode: Mode::WorldReadable,
            };
            create_dir_all_with(parent, &options).map_err(AgentSettingsError::File)?;
            #[cfg(unix)]
            open_folder_to_all(parent)?;
        }
        let options = WriteOptions {
            mode: Mode::WorldReadable,
            skip_unchanged: true,
            ..WriteOptions::default()
        };
        write_with(&self.path, document.to_string(), &options).map_err(AgentSettingsError::File)?;
        Ok(())
    }
}

/// Lets every user read and list `folder`, an existing folder that the umask
/// or an administrator may have closed.
#[cfg(unix)]
fn open_folder_to_all(folder: &Path) -> Result<(), Error> {
    use std::fs::{Permissions, metadata, set_permissions};
    use std::os::unix::fs::PermissionsExt;

    let file_error = |source| AgentSettingsError::Folder {
        path: folder.to_path_buf(),
        source,
    };
    let mode = metadata(folder).map_err(file_error)?.permissions().mode() & 0o777;
    if mode & 0o755 != 0o755 {
        set_permissions(folder, Permissions::from_mode(mode | 0o755)).map_err(file_error)?;
    }
    Ok(())
}

/// Sets `hooks = true` in the `features` table of `document`, which it adds if
/// needed. The error is a `features` key that is not a table.
fn pin_hooks_feature(document: &mut DocumentMut) -> Result<(), SettingsError> {
    let Some(features) = document.get_mut("features") else {
        let mut features = Table::new();
        features.insert("hooks", toml_edit::value(true));
        document.insert("features", Item::Table(features));
        return Ok(());
    };
    let Some(features) = features.as_table_like_mut() else {
        return Err(SettingsError::Update(
            "expected a mapping at 'features'".to_owned(),
        ));
    };
    if features.get("hooks").and_then(Item::as_bool) != Some(true) {
        features.insert("hooks", toml_edit::value(true));
    }
    Ok(())
}

/// The merge of a template into a settings file.
struct Merge<'command> {
    agent: Agent,
    /// The hook command.
    command: &'command HookCommand,
    /// The executable of the hook command, to write the hook in the exec form.
    executable: Option<String>,
    stats: InstallationStats,
}

impl Merge<'_> {
    /// Fills `config` with `template`, and leaves the other keys untouched.
    /// Inside lists, the locator of the agent finds the object to update, or a
    /// new object is added. `event` is the event of the hooks being filled.
    fn fill(
        &mut self,
        config: &mut Map<String, Value>,
        template: &Map<String, Value>,
        event: &str,
    ) -> Result<(), SettingsError> {
        for (key, value) in template {
            match value {
                Value::Object(template) => {
                    let entry = config
                        .entry(key.clone())
                        .or_insert_with(|| Value::Object(Map::new()));
                    let Value::Object(entry) = entry else {
                        return Err(SettingsError::Update(format!(
                            "expected a mapping at '{key}'"
                        )));
                    };
                    self.fill(entry, template, event)?;
                }
                Value::Array(items) => self.fill_list(config, key, items, event)?,
                _ => self.fill_scalar(config, key, value, event),
            }
        }
        Ok(())
    }

    /// Fills the list at `key` of `config` with the objects of `items`.
    fn fill_list(
        &mut self,
        config: &mut Map<String, Value>,
        key: &str,
        items: &[Value],
        event: &str,
    ) -> Result<(), SettingsError> {
        let list = config
            .entry(key.to_owned())
            .or_insert_with(|| Value::Array(Vec::new()));
        let Value::Array(list) = list else {
            return Err(SettingsError::Update(format!(
                "expected a list of objects at '{key}'"
            )));
        };
        for template_item in items {
            let template_item = template_item
                .as_object()
                .expect("template lists hold objects");
            // The event of a slot is the key of its list, such as
            // `hooks.PreToolUse`, or the trigger of a hook entry at the top level.
            let item_event = if !event.is_empty() {
                event.to_owned()
            } else if key == "hooks" {
                ["trigger", "type"]
                    .iter()
                    .find_map(|name| template_item.get(*name).and_then(Value::as_str))
                    .unwrap_or(key)
                    .to_owned()
            } else {
                key.to_owned()
            };
            if self.locates_by_command(template_item) {
                check_commands(list)?;
            }
            let index = match self.locate(list, template_item) {
                Some(index) => index,
                None => {
                    list.push(Value::Object(template_item.clone()));
                    list.len() - 1
                }
            };
            let Value::Object(entry) = &mut list[index] else {
                unreachable!("the locator returns objects only")
            };
            self.fill(entry, template_item, &item_event)?;
        }
        Ok(())
    }

    /// Returns the index, in `list`, of the object that `template` describes.
    /// Items that are not objects are ignored.
    fn locate(&self, list: &[Value], template: &Map<String, Value>) -> Option<usize> {
        list.iter().position(|item| {
            item.as_object()
                .is_some_and(|candidate| self.agent_matches(candidate, template))
        })
    }

    /// Whether the agent tells the objects that `template` describes apart by
    /// their `command`.
    fn locates_by_command(&self, template: &Map<String, Value>) -> bool {
        match self.agent {
            Agent::Kiro | Agent::Vibe => false,
            Agent::Cursor => true,
            Agent::Junie if template.contains_key("hooks") => false,
            _ => !template.contains_key("matcher"),
        }
    }

    /// Whether `candidate` is the object that `template` describes, as the
    /// agent tells its hook entries apart.
    fn agent_matches(&self, candidate: &Map<String, Value>, template: &Map<String, Value>) -> bool {
        if self.locates_by_command(template) {
            return holds_ggshield_command(candidate);
        }
        match self.agent {
            Agent::Kiro => candidate.get("trigger") == template.get("trigger"),
            Agent::Vibe => candidate.get("name") == template.get("name"),
            Agent::Junie if template.contains_key("hooks") => {
                let Some(Value::Array(commands)) = candidate.get("hooks") else {
                    return false;
                };
                commands.iter().any(|command| {
                    command
                        .get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|command| {
                            command.contains("ggshield") || command == COMMAND_SLOT
                        })
                })
            }
            _ => candidate.get("matcher") == template.get("matcher"),
        }
    }

    /// Fills the scalar at `key` of `config`. A slot of the hook command gets
    /// the command, unless a ggshield command or another command holds it.
    fn fill_scalar(
        &mut self,
        config: &mut Map<String, Value>,
        key: &str,
        value: &Value,
        event: &str,
    ) {
        config
            .entry(key.to_owned())
            .or_insert_with(|| value.clone());
        if value.as_str() != Some(COMMAND_SLOT) {
            return;
        }
        let mut new_command = self.command.as_str().to_owned();
        let mut new_executable = self.executable.clone();
        let current = config.get(key).cloned().unwrap_or(Value::Null);
        match current.as_str() {
            Some(held) if held.contains("ggshield") => {
                self.stats.already_present += 1;
                match entry_command(config, key) {
                    None => self.stats.missing.push(event.to_owned()),
                    Some(existing) => {
                        if let Some((command, executable)) =
                            self.check_ggshield_command(config, key, existing, event)
                        {
                            new_command = command;
                            new_executable = executable;
                        }
                    }
                }
            }
            Some(COMMAND_SLOT) => self.stats.missing.push(event.to_owned()),
            _ => self.stats.foreign.push(event.to_owned()),
        }
        if config.get(key).and_then(Value::as_str) != Some(COMMAND_SLOT) {
            return;
        }
        match new_executable {
            None => {
                config.insert(key.to_owned(), Value::from(new_command));
                config.remove("args");
            }
            Some(executable) => {
                config.insert(key.to_owned(), Value::from(executable));
                config.insert("args".to_owned(), Value::from(NATIVE_HOOK_ARGS.to_vec()));
            }
        }
        self.stats.added += 1;
    }

    /// Checks `existing`, the ggshield command that the slot at `key` of `config`
    /// holds. A command that this one replaces is marked for replacement. A
    /// command of another live ggshield only changes form, and its command and
    /// executable are returned for the slot.
    fn check_ggshield_command(
        &mut self,
        config: &mut Map<String, Value>,
        key: &str,
        existing: String,
        event: &str,
    ) -> Option<(String, Option<String>)> {
        let installed = command_executable(&existing);
        self.stats.command = Some(existing.clone());
        let form = if config.contains_key("args") == self.executable.is_some() {
            HookForm::Same
        } else {
            HookForm::Changed
        };
        let mut live = true;
        let mut kept = None;
        if self.command.replaces(&existing, form) {
            config.insert(key.to_owned(), Value::from(COMMAND_SLOT));
            live = installed
                .as_deref()
                .is_some_and(|path| Path::new(path).exists());
        } else if form == HookForm::Changed
            && let Some(installed) = installed
            && is_ggshield_executable(&installed)
            && (self.executable.is_none() || installed.to_lowercase().ends_with(".exe"))
        {
            config.insert(key.to_owned(), Value::from(COMMAND_SLOT));
            kept = Some((existing, self.executable.as_ref().map(|_| installed)));
        }
        if live {
            self.stats.configured.push(event.to_owned());
        } else {
            self.stats.missing.push(event.to_owned());
        }
        kept
    }

    /// Merges the template into the `hooks` of `document`, and returns the
    /// document. The hooks are merged as JSON, then each changed or new hook is
    /// written back, so that the rest of the document keeps its comments and
    /// layout.
    fn fill_toml(
        &mut self,
        mut document: DocumentMut,
        template: &Map<String, Value>,
    ) -> Result<DocumentMut, SettingsError> {
        let hooks = match document.get("hooks") {
            None => Vec::new(),
            Some(item) => toml_hooks(item)?,
        };
        let mut config = Map::new();
        config.insert("hooks".to_owned(), Value::Array(hooks.clone()));
        self.fill(&mut config, template, "")?;
        let Some(Value::Array(merged)) = config.remove("hooks") else {
            unreachable!("the merge keeps the hooks list")
        };
        let Some(item) = document.get_mut("hooks") else {
            document.insert("hooks", Item::Value(new_inline_hooks(&merged).into()));
            return Ok(document);
        };
        for (index, hook) in merged.iter().enumerate() {
            let Value::Object(hook) = hook else {
                continue;
            };
            if hooks.get(index).and_then(Value::as_object) != Some(hook) {
                *item = with_toml_hook(take(item), index, hook);
            }
        }
        Ok(document)
    }
}

impl Merge<'_> {
    /// Merges the template into the `hooks` table of a managed `document`. The
    /// table is written back only if the merge changed it, as tables of arrays
    /// of tables, which an administrator reads more easily than inline arrays.
    fn fill_managed(
        &mut self,
        document: &mut DocumentMut,
        template: &Map<String, Value>,
    ) -> Result<(), SettingsError> {
        let mut config = Map::new();
        if let Some(item) = document.get("hooks") {
            let hooks = toml_to_json(item);
            if !hooks.is_object() {
                return Err(SettingsError::Update(
                    "expected a mapping at 'hooks'".to_owned(),
                ));
            }
            config.insert("hooks".to_owned(), hooks);
        }
        let before = config.clone();
        self.fill(&mut config, template, "")?;
        if config == before {
            return Ok(());
        }
        let Some(Value::Object(hooks)) = config.get("hooks") else {
            unreachable!("the merge keeps the hooks table")
        };
        let mut table = Table::new();
        table.set_implicit(true);
        for (event, groups) in hooks {
            table.insert(event, json_to_toml_item(groups));
        }
        document.insert("hooks", Item::Table(table));
        Ok(())
    }
}

/// Converts a JSON value to a TOML item. A list of objects becomes an array of
/// tables.
fn json_to_toml_item(value: &Value) -> Item {
    let Value::Array(items) = value else {
        return Item::Value(json_to_toml(value));
    };
    if items.is_empty() || !items.iter().all(Value::is_object) {
        return Item::Value(json_to_toml(value));
    }
    let mut tables = ArrayOfTables::new();
    for item in items.iter().filter_map(Value::as_object) {
        let mut table = Table::new();
        for (key, value) in item {
            table.insert(key, json_to_toml_item(value));
        }
        tables.push(table);
    }
    Item::ArrayOfTables(tables)
}

/// Whether `handler` is a hook entry that runs a ggshield command that ggshield
/// writes.
fn is_ggshield_handler(handler: &Value) -> bool {
    let Some(handler) = handler.as_object() else {
        return false;
    };
    if !handler.get("command").is_some_and(Value::is_string) {
        return false;
    }
    entry_command(handler, "command")
        .and_then(|command| command_executable(&command))
        .is_some_and(|executable| is_ggshield_executable(&executable))
}

/// Whether the `command` of `candidate` runs ggshield, or is a slot of the hook
/// command.
fn holds_ggshield_command(candidate: &Map<String, Value>) -> bool {
    candidate
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|command| command.contains("ggshield") || command.contains(COMMAND_SLOT))
}

/// Fails if an object of `list` has a `command` that is not a string, which the
/// agent could not run.
fn check_commands(list: &[Value]) -> Result<(), SettingsError> {
    let invalid = list.iter().filter_map(Value::as_object).any(|candidate| {
        candidate
            .get("command")
            .is_some_and(|command| !command.is_string())
    });
    if invalid {
        return Err(SettingsError::Update(
            "a hook command is not a string".to_owned(),
        ));
    }
    Ok(())
}

/// Returns the command line that the hook entry `entry` runs: its `key`, followed
/// by its `args` in the exec form. `None` when `args` is not a list of strings.
fn entry_command(entry: &Map<String, Value>, key: &str) -> Option<String> {
    let command = entry.get(key)?.as_str()?;
    let Some(args) = entry.get("args") else {
        return Some(command.to_owned());
    };
    let Value::Array(args) = args else {
        return None;
    };
    let mut argv = vec![command.to_owned()];
    for arg in args {
        argv.push(arg.as_str()?.to_owned());
    }
    if cfg!(windows) {
        return Some(windows_command_line(&argv));
    }
    try_join(argv.iter().map(String::as_str)).ok()
}

/// Joins `argv` as Python's `subprocess.list2cmdline` does.
fn windows_command_line(argv: &[String]) -> String {
    let mut line = String::new();
    for (index, arg) in argv.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        let quote = arg.is_empty() || arg.contains([' ', '\t']);
        if quote {
            line.push('"');
        }
        let mut backslashes = 0;
        for character in arg.chars() {
            match character {
                '\\' => backslashes += 1,
                '"' => {
                    line.push_str(&"\\".repeat(backslashes * 2 + 1));
                    line.push('"');
                    backslashes = 0;
                }
                _ => {
                    line.push_str(&"\\".repeat(backslashes));
                    backslashes = 0;
                    line.push(character);
                }
            }
        }
        if quote {
            line.push_str(&"\\".repeat(backslashes * 2));
            line.push('"');
        } else {
            line.push_str(&"\\".repeat(backslashes));
        }
    }
    line
}

/// Reads the settings file at `path` as text, or `None` when it does not exist.
fn read_text(path: &Path) -> Result<Option<String>, Error> {
    match read(path) {
        Ok(bytes) => Ok(Some(
            decode(&bytes).map_err(|error| error.into_error(path))?,
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(AgentSettingsError::File(error).into()),
    }
}

/// Parses `text`, the TOML settings file at `path`.
fn parse_toml(text: &str, path: &Path) -> Result<DocumentMut, Error> {
    text.parse::<DocumentMut>()
        .map_err(|error| SettingsError::Parse(toml_message(&error, text)).into_error(path))
}

/// Returns `bytes` as text. A byte order mark is refused, as Python's `json`
/// module refuses it: an agent may not read the file either.
fn decode(bytes: &[u8]) -> Result<String, SettingsError> {
    if bytes.starts_with(UTF8_BYTE_ORDER_MARK) {
        return Err(SettingsError::Parse(
            "Unexpected UTF-8 BOM (decode using utf-8-sig)".to_owned(),
        ));
    }
    String::from_utf8(bytes.to_vec()).map_err(|error| SettingsError::Parse(error.to_string()))
}

/// Parses a JSON settings file. Its top level must be an object.
fn parse_json(text: &str) -> Result<Map<String, Value>, SettingsError> {
    match from_str::<Value>(text) {
        Ok(Value::Object(config)) => Ok(config),
        Ok(_) => Err(SettingsError::Update(
            "expected a mapping at the top level".to_owned(),
        )),
        Err(error) => Err(SettingsError::Parse(error.to_string())),
    }
}

/// Returns the message of a TOML parse error in `text` on one line, with the
/// line and column where it starts.
fn toml_message(error: &TomlError, text: &str) -> String {
    let message = error.message().trim_end();
    let Some(span) = error.span() else {
        return message.to_owned();
    };
    let before = &text[..span.start.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .unwrap_or_default()
        .chars()
        .count()
        + 1;
    format!("{message} (at line {line}, column {column})")
}

/// Returns the hooks of the `hooks` item of a TOML document, as JSON. The error is
/// an item that is not a list.
fn toml_hooks(item: &Item) -> Result<Vec<Value>, SettingsError> {
    let not_a_list = || SettingsError::Update("expected a list of objects at 'hooks'".to_owned());
    let mut hooks = Vec::new();
    match item {
        Item::ArrayOfTables(tables) => {
            for table in tables.iter() {
                hooks.push(toml_to_json(&Item::Table(table.clone())));
            }
        }
        Item::Value(toml_edit::Value::Array(array)) => {
            for value in array.iter() {
                hooks.push(toml_value_to_json(value));
            }
        }
        _ => return Err(not_a_list()),
    }
    Ok(hooks)
}

/// Returns the `hooks` item with the hook at `index` written: its new keys and
/// its changed values, or a new entry after the last one.
fn with_toml_hook(mut item: Item, index: usize, hook: &Map<String, Value>) -> Item {
    match &mut item {
        Item::ArrayOfTables(tables) => {
            if let Some(table) = tables.get_mut(index) {
                for (key, value) in hook {
                    if table.get(key).map(toml_to_json).as_ref() != Some(value) {
                        table.insert(key, Item::Value(json_to_toml(value)));
                    }
                }
            } else {
                tables.push(new_table(hook));
            }
        }
        Item::Value(toml_edit::Value::Array(array)) => {
            if let Some(toml_edit::Value::InlineTable(table)) = array.get_mut(index) {
                for (key, value) in hook {
                    if table.get(key).map(toml_value_to_json).as_ref() != Some(value) {
                        table.insert(key, json_to_toml(value));
                    }
                }
            } else {
                array.push(new_inline_table(hook));
            }
        }
        _ => {}
    }
    item
}

/// Returns the `hooks` list of a new TOML document, laid out as Python's
/// `tomlkit` writes it: one line, with no space after the commas of a table.
fn new_inline_hooks(hooks: &[Value]) -> Array {
    let mut array = Array::new();
    for (index, hook) in hooks.iter().enumerate() {
        let Value::Object(hook) = hook else {
            continue;
        };
        let mut table = new_inline_table(hook);
        table
            .decor_mut()
            .set_prefix(if index == 0 { "" } else { " " });
        table.decor_mut().set_suffix("");
        array.push_formatted(toml_edit::Value::InlineTable(table));
    }
    array
}

/// Returns `hook` as an inline table, laid out as `tomlkit` writes it.
fn new_inline_table(hook: &Map<String, Value>) -> InlineTable {
    let mut table = InlineTable::new();
    for (key, value) in hook {
        let mut value = json_to_toml(value);
        value.decor_mut().set_prefix(" ");
        value.decor_mut().set_suffix("");
        table.insert(key, value);
        if let Some(mut key) = table.key_mut(key) {
            key.leaf_decor_mut().set_prefix("");
            key.leaf_decor_mut().set_suffix(" ");
        }
    }
    table.set_preamble("");
    table
}

/// Returns `hook` as a table of an array of tables.
fn new_table(hook: &Map<String, Value>) -> Table {
    let mut table = Table::new();
    // Right after the previous table, as `tomlkit` writes it.
    table.decor_mut().set_prefix("");
    for (key, value) in hook {
        table.insert(key, Item::Value(json_to_toml(value)));
    }
    table
}

/// Converts a TOML item to JSON. Dates become strings.
fn toml_to_json(item: &Item) -> Value {
    match item {
        Item::None => Value::Null,
        Item::Value(value) => toml_value_to_json(value),
        Item::Table(table) => Value::Object(
            table
                .iter()
                .map(|(key, item)| (key.to_owned(), toml_to_json(item)))
                .collect(),
        ),
        Item::ArrayOfTables(tables) => Value::Array(
            tables
                .iter()
                .map(|table| toml_to_json(&Item::Table(table.clone())))
                .collect(),
        ),
    }
}

fn toml_value_to_json(value: &toml_edit::Value) -> Value {
    match value {
        toml_edit::Value::String(string) => Value::from(string.value().as_str()),
        toml_edit::Value::Integer(integer) => Value::from(*integer.value()),
        toml_edit::Value::Float(float) => Value::from(*float.value()),
        toml_edit::Value::Boolean(boolean) => Value::from(*boolean.value()),
        toml_edit::Value::Datetime(datetime) => Value::from(datetime.value().to_string()),
        toml_edit::Value::Array(array) => {
            Value::Array(array.iter().map(toml_value_to_json).collect())
        }
        toml_edit::Value::InlineTable(table) => Value::Object(
            table
                .iter()
                .map(|(key, value)| (key.to_owned(), toml_value_to_json(value)))
                .collect(),
        ),
    }
}

/// Converts a JSON value of a hook to TOML. `null` has no TOML value and becomes
/// an empty string.
fn json_to_toml(value: &Value) -> toml_edit::Value {
    match value {
        Value::Null => toml_edit::Value::from(""),
        Value::Bool(boolean) => toml_edit::Value::from(*boolean),
        Value::Number(number) => match number.as_i64() {
            Some(integer) => toml_edit::Value::from(integer),
            None => toml_edit::Value::from(number.as_f64().unwrap_or_default()),
        },
        Value::String(string) => basic_string(string),
        Value::Array(items) => toml_edit::Value::Array(items.iter().map(json_to_toml).collect()),
        Value::Object(map) => {
            let mut table = InlineTable::new();
            for (key, value) in map {
                table.insert(key, json_to_toml(value));
            }
            toml_edit::Value::InlineTable(table)
        }
    }
}

/// Returns `string` as a TOML basic string, as `tomlkit` writes it: in double
/// quotes, with quotes, backslashes and control characters escaped. `toml_edit`
/// would pick a literal string for a string with backslashes, such as a
/// Windows path.
fn basic_string(string: &str) -> toml_edit::Value {
    let mut repr = String::from('"');
    for character in string.chars() {
        match character {
            '"' => repr.push_str("\\\""),
            '\\' => repr.push_str("\\\\"),
            '\u{8}' => repr.push_str("\\b"),
            '\t' => repr.push_str("\\t"),
            '\n' => repr.push_str("\\n"),
            '\u{c}' => repr.push_str("\\f"),
            '\r' => repr.push_str("\\r"),
            '\u{0}'..='\u{1f}' | '\u{7f}' => {
                repr.push_str(&format!("\\u{:04x}", u32::from(character)));
            }
            _ => repr.push(character),
        }
    }
    repr.push('"');
    // Parsed values keep their text, which `toml_edit` writes back as it is.
    repr.parse()
        .unwrap_or_else(|_| toml_edit::Value::from(string))
}

/// Returns `value` as JSON indented by `indent`, with the characters outside
/// ASCII escaped, as Python's `json.dump` writes it.
///
/// Panics if `value` cannot be serialized as JSON, such as a map with keys
/// that are not texts.
pub fn to_ascii_json(value: &impl Serialize, indent: &[u8]) -> String {
    let mut bytes = Vec::new();
    let mut serializer = Serializer::with_formatter(
        &mut bytes,
        AsciiFormatter(PrettyFormatter::with_indent(indent)),
    );
    value
        .serialize(&mut serializer)
        .expect("a JSON value serializes");
    String::from_utf8(bytes).expect("the output is ASCII")
}

/// A pretty formatter that escapes the characters outside ASCII as `\uXXXX`.
struct AsciiFormatter<'indent>(PrettyFormatter<'indent>);

impl Formatter for AsciiFormatter<'_> {
    fn write_string_fragment<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        for character in fragment.chars() {
            if character.is_ascii() {
                writer.write_all(&[character as u8])?;
            } else {
                let mut units = [0u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    write!(writer, "\\u{unit:04x}")?;
                }
            }
        }
        Ok(())
    }

    fn write_char_escape<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        escape: CharEscape,
    ) -> io::Result<()> {
        self.0.write_char_escape(writer, escape)
    }

    fn begin_array<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_array(writer)
    }

    fn end_array<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_array(writer)
    }

    fn begin_array_value<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.0.begin_array_value(writer, first)
    }

    fn end_array_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_array_value(writer)
    }

    fn begin_object<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_object(writer)
    }

    fn end_object<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_object(writer)
    }

    fn begin_object_key<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.0.begin_object_key(writer, first)
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_object_value(writer)
    }

    fn end_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_object_value(writer)
    }
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use serde_json::json;
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;

    /// GIVEN a string with a backslash, a quote and control characters
    /// WHEN it is written to a TOML file
    /// THEN it is a basic string escaped as `tomlkit` escapes it.
    #[test]
    fn a_toml_string_is_written_as_tomlkit_writes_it() {
        let value = basic_string("C:\\a\\b \"q\" \t é \u{1}");

        assert_eq!(value.to_string(), r#""C:\\a\\b \"q\" \t é \u0001""#);
        assert_eq!(value.as_str(), Some("C:\\a\\b \"q\" \t é \u{1}"));
    }

    /// GIVEN the arguments of a hook command
    /// WHEN they are joined for the Windows exec form
    /// THEN the line is the one of Python's `subprocess.list2cmdline`.
    #[parameterized(
        plain = { &["ggshield", "scan"], "ggshield scan" },
        space = { &[r"C:\Program Files\gg.exe", "x"], r#""C:\Program Files\gg.exe" x"# },
        empty = { &["gg", ""], r#"gg """# },
        tab = { &["a\tb"], "\"a\tb\"" },
        quote = { &[r#"say"hi"#], r#"say\"hi"# },
        backslashes_before_quote = { &[r#"a\\"b"#], r#"a\\\\\"b"# },
        trailing_backslash_quoted = { &[r"C:\dir with space\"], r#""C:\dir with space\\""# },
        trailing_backslash_unquoted = { &[r"C:\dir\"], r"C:\dir\" },
        backslash_not_before_quote = { &[r"a\b"], r"a\b" },
    )]
    fn the_windows_command_line_matches_list2cmdline(argv: &[&str], expected: &str) {
        let argv: Vec<String> = argv.iter().map(|arg| arg.to_string()).collect();

        assert_eq!(windows_command_line(&argv), expected);
    }

    /// GIVEN a Codex `hooks.json` whose groups hold ggshield handlers after a
    /// handler of another command, and an event without a ggshield handler
    /// WHEN its ggshield handlers are listed
    /// THEN each comes with its event, the index of its group and its own index.
    #[test]
    fn ggshield_handlers_come_with_their_indexes() {
        let folder = tempdir().expect("a temporary folder");
        let path = folder.path().join("hooks.json");
        let audit = json!({"type": "command", "command": "/opt/audit.sh"});
        let ggshield =
            json!({"type": "command", "command": "/usr/bin/ggshield secret scan ai-hook"});
        let hooks = json!({"hooks": {
            "PreToolUse": [{"hooks": [audit]}, {"hooks": [audit, ggshield]}],
            "UserPromptSubmit": [{"hooks": [ggshield]}],
            "Stop": [{"hooks": [audit]}],
        }});
        write(&path, hooks.to_string()).expect("the file is written");

        let handlers = HookSettings::read(Agent::Codex, &path)
            .expect("the file is read")
            .ggshield_handlers();

        let handler = |event: &str, group, index| GgshieldHandler {
            event: event.to_owned(),
            group,
            index,
        };
        assert_eq!(
            handlers,
            [
                handler("PreToolUse", 1, 1),
                handler("UserPromptSubmit", 0, 0)
            ]
        );
    }
}
