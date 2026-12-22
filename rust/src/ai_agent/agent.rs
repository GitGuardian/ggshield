//! The AI coding assistants and what ggshield knows of each.

use std::env::var_os;
use std::fmt::{self, Display, Formatter};
use std::fs::read_to_string;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, from_str, json};

use crate::ai_agent::managed::{
    codex_hooks_disabled_reason, codex_managed_hooks_warning, codex_requirements_path,
};
use crate::ai_agent::{HookCommand, HookSettings, InstallationStats, mark_configured};
use crate::error::Error;
use crate::utils::expand_tilde;

/// The value of a template that stands for the hook command. It is replaced
/// while the template is merged into a settings file.
pub(super) const COMMAND_SLOT: &str = "<COMMAND>";

/// The hint of a Codex hook that has no recorded approval.
const CODEX_APPROVAL_HINT: &str =
    "Codex may need you to approve the hook: open Codex and type /hooks";

/// The events that Junie runs the hook for.
const JUNIE_EVENTS: [&str; 3] = ["UserPromptSubmit", "PreToolUse", "PostToolUse"];

/// The matcher of Kiro that matches every tool.
const KIRO_ALL_TOOLS: &str = ".*";

/// An AI coding assistant that runs the ggshield AI hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Agent {
    ClaudeCode,
    Codex,
    Copilot,
    /// Grok Build, formerly Cursor, and the legacy Cursor CLI.
    #[value(alias = "grok-build")]
    Cursor,
    Grok,
    Junie,
    Kiro,
    Vibe,
    Vscode,
}

/// The format of a settings file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsFormat {
    Json,
    Toml,
}

/// Why Codex may not run a ggshield hook that its settings hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookDoubt {
    /// `config.toml` turns every hook off, as the text tells.
    HooksOff(String),
    /// `config.toml` records that the user turned a ggshield handler off.
    HandlerOff,
    /// `config.toml` holds no approval of a ggshield handler. It does not prove
    /// that Codex waits for one: only Codex knows.
    NoApproval,
}

impl HookDoubt {
    /// The hint that `machine doctor` shows below the hook.
    pub fn hint(&self) -> &str {
        match self {
            HookDoubt::HooksOff(reason) => reason,
            HookDoubt::HandlerOff | HookDoubt::NoApproval => CODEX_APPROVAL_HINT,
        }
    }
}

/// The ggshield hook found in the global settings file of an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledHook {
    /// Whether every event the agent needs runs a ggshield command.
    pub hooks_installed: bool,
    /// The ggshield command found in the file, if any.
    pub hooks_command: Option<String>,
}

impl From<HookFileStatus> for InstalledHook {
    fn from(status: HookFileStatus) -> Self {
        Self {
            hooks_installed: status.state == HookState::Configured,
            hooks_command: status.command,
        }
    }
}

/// How much of the ggshield hook a settings file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookState {
    /// Every event the agent needs runs a ggshield command that exists.
    Configured,
    /// Some events run ggshield, others run nothing or another command.
    Partial,
    /// No event runs ggshield.
    NotConfigured,
    /// The file cannot be read, parsed or updated.
    Unreadable,
}

impl Display for HookState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HookState::Configured => "configured",
            HookState::Partial => "partial",
            HookState::NotConfigured => "not configured",
            HookState::Unreadable => "unreadable",
        })
    }
}

/// The ggshield hook found in a settings file of an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookFileStatus {
    /// The settings file.
    pub path: PathBuf,
    /// How much of the ggshield hook the file holds.
    pub state: HookState,
    /// The events whose slot runs no ggshield, or one that no longer exists.
    pub missing: Vec<String>,
    /// The events whose slot another command holds.
    pub foreign: Vec<String>,
    /// The ggshield command found in the file, if any.
    pub command: Option<String>,
    /// Why the file cannot be read, parsed or updated, if it cannot.
    pub error: Option<String>,
}

impl HookFileStatus {
    /// The status of the file at `path`, which cannot be read, parsed or
    /// updated for the reason `error`, if one is known.
    fn unreadable(path: &Path, error: Option<String>) -> Self {
        Self {
            path: path.to_path_buf(),
            state: HookState::Unreadable,
            missing: Vec::new(),
            foreign: Vec::new(),
            command: None,
            error,
        }
    }
}

/// What a global install did to the settings file of an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    /// The settings file that was written.
    pub settings_path: PathBuf,
    /// What the install did to the hook slots of the file.
    pub stats: InstallationStats,
}

impl Agent {
    /// Every agent, in the order in which they are detected.
    pub const ALL: [Agent; 9] = [
        Agent::Vibe,
        Agent::Cursor,
        Agent::Grok,
        Agent::Codex,
        Agent::Vscode,
        Agent::Junie,
        Agent::Kiro,
        Agent::Copilot,
        Agent::ClaudeCode,
    ];

    /// The name of the agent, as `--agent` accepts it, such as `claude-code`.
    pub fn name(self) -> &'static str {
        match self {
            Agent::ClaudeCode => "claude-code",
            Agent::Codex => "codex",
            Agent::Copilot => "copilot",
            Agent::Cursor => "cursor",
            Agent::Grok => "grok",
            Agent::Junie => "junie",
            Agent::Kiro => "kiro",
            Agent::Vibe => "vibe",
            Agent::Vscode => "vscode",
        }
    }

    /// The name shown to the user, such as "Claude Code".
    pub fn display_name(self) -> &'static str {
        match self {
            Agent::ClaudeCode => "Claude Code",
            Agent::Codex => "Codex",
            Agent::Copilot => "Copilot CLI",
            Agent::Cursor => "Grok Build",
            Agent::Grok => "Grok Build CLI",
            Agent::Junie => "Junie CLI",
            Agent::Kiro => "Kiro",
            Agent::Vibe => "Mistral Vibe",
            Agent::Vscode => "VSCode",
        }
    }

    /// Whether the agent is installed for the user of `home`: its config folder
    /// exists.
    pub fn is_present(self, home: &Path) -> bool {
        self.config_folder(home).exists()
    }

    /// Whether the config folder of the agent is a folder in `home`.
    pub fn has_config_folder(self, home: &Path) -> bool {
        self.config_folder(home).is_dir()
    }

    /// The path of the global hook settings file of the user of `home`.
    pub fn global_settings_path(self, home: &Path) -> PathBuf {
        match self {
            Agent::ClaudeCode => home.join(".claude").join("settings.json"),
            Agent::Codex => home.join(".codex").join("hooks.json"),
            // Copilot CLI reads the hooks file of VSCode.
            Agent::Copilot | Agent::Vscode => {
                home.join(".copilot").join("hooks").join("hooks.json")
            }
            Agent::Cursor => home.join(".cursor").join("hooks.json"),
            Agent::Grok => self.config_folder(home).join("hooks").join("ggshield.json"),
            Agent::Junie => home.join(".junie").join("config.json"),
            Agent::Kiro => home.join(".kiro").join("hooks").join("ggshield.json"),
            Agent::Vibe => self.config_folder(home).join("hooks.toml"),
        }
    }

    /// The format of the hook settings file.
    pub fn settings_format(self) -> SettingsFormat {
        match self {
            Agent::Vibe => SettingsFormat::Toml,
            _ => SettingsFormat::Json,
        }
    }

    /// The warning to show after a global install, when the agent needs one
    /// more step before it loads the hooks.
    pub fn post_install_warning(self) -> Option<&'static str> {
        match self {
            Agent::Codex => Some(
                "Codex runs a hook only once you approve it. Start 'codex' and accept the hook \
                 review, otherwise these hooks are installed but scan nothing.",
            ),
            Agent::Junie => Some(
                "Junie loads hooks when a session starts, so restart it for these to take \
                 effect. Two gaps to know about: hooks are an Early Access feature, so a stable \
                 build may ignore this file entirely, and the prompt event fires in the \
                 interactive TUI only, so prompts submitted in batch (-p) or ACP mode are not \
                 scanned. Tool calls are scanned in both TUI and batch.",
            ),
            Agent::Grok => Some(
                "Grok runs your own hooks only in folders you trust, so trust each project \
                 when Grok asks, or run /hooks-trust in it. Headless runs (grok -p) trust the \
                 folder for these hooks.",
            ),
            Agent::Kiro => Some(
                "Kiro loads hooks when a session starts: restart Kiro, or open a new chat, for \
                 these to take effect. The Kiro IDE runs no hooks in an untrusted workspace: \
                 trust the workspace, then open a new chat.",
            ),
            _ => None,
        }
    }

    /// Adds the ggshield hook that runs `command` to the global settings file of
    /// the user of `home`, keeps everything else in the file, and records the
    /// install for `machine doctor`. The error is a settings file that cannot be
    /// read, parsed, updated or written.
    pub fn install_global_hooks(
        self,
        home: &Path,
        command: &HookCommand,
    ) -> Result<InstallOutcome, Error> {
        let settings_path = self.global_settings_path(home);
        let mut settings = HookSettings::read(self, &settings_path)?;
        let stats = settings
            .install(command)
            .map_err(|error| error.into_error(&settings_path))?;
        settings.write()?;
        mark_configured(self);
        Ok(InstallOutcome {
            settings_path,
            stats,
        })
    }

    /// Reads back the ggshield hook that the agent runs for the user of `home`:
    /// the one of the managed settings file `managed` when it holds a working
    /// hook, otherwise the one of the global settings file of the user. A file
    /// that cannot be read, parsed or updated holds no hook.
    pub fn installed_hook(
        self,
        home: &Path,
        managed: Option<&Path>,
        command: &HookCommand,
    ) -> InstalledHook {
        self.read_hook_file_status(home, managed, command).into()
    }

    /// Reads back the ggshield hook that the agent runs for the user of `home`:
    /// the one of its managed settings file when that file holds a working hook,
    /// otherwise the one of the global settings file of the user. A file that
    /// cannot be read, parsed or updated, or a missing `command`, gives
    /// `HookState::Unreadable`.
    pub fn hook_file_status(self, home: &Path, command: Option<&HookCommand>) -> HookFileStatus {
        let Some(command) = command else {
            return HookFileStatus::unreadable(&self.global_settings_path(home), None);
        };
        self.read_hook_file_status(home, self.managed_settings_path().as_deref(), command)
    }

    /// Reads back the ggshield hook of the settings file of the project in
    /// `project`, at `local_settings_path`. An empty `project` is the current
    /// directory, and the path of the status is then relative.
    pub fn project_hook_file_status(self, project: &Path, command: &HookCommand) -> HookFileStatus {
        let path = project.join(self.local_settings_path());
        read_back_hook(HookSettings::read(self, &path), command, &path)
    }

    /// The hook settings file of a project, relative to its directory.
    pub fn local_settings_path(self) -> PathBuf {
        match self {
            Agent::ClaudeCode => Path::new(".claude").join("settings.json"),
            Agent::Codex => Path::new(".codex").join("hooks.json"),
            Agent::Copilot | Agent::Vscode => Path::new(".github").join("hooks").join("hooks.json"),
            Agent::Cursor => Path::new(".cursor").join("hooks.json"),
            Agent::Grok => Path::new(".grok").join("hooks").join("ggshield.json"),
            Agent::Junie => Path::new(".junie").join("config.json"),
            Agent::Kiro => Path::new(".kiro").join("hooks").join("ggshield.json"),
            Agent::Vibe => Path::new(".vibe").join("hooks.toml"),
        }
    }

    /// The ggshield hook of the managed settings file `managed` when it holds a
    /// working hook, otherwise the one of the global settings file of the user.
    fn read_hook_file_status(
        self,
        home: &Path,
        managed: Option<&Path>,
        command: &HookCommand,
    ) -> HookFileStatus {
        match managed.filter(|path| self.has_managed_hook(path, command)) {
            Some(path) => read_back_hook(HookSettings::read_managed(self, path), command, path),
            None => {
                let path = self.global_settings_path(home);
                read_back_hook(HookSettings::read(self, &path), command, &path)
            }
        }
    }

    /// Which setting turns every hook of the agent off, if one does. Only Claude
    /// Code has one: `disableAllHooks`. The most specific file that sets it to
    /// true or false wins: `.claude/settings.local.json` then
    /// `.claude/settings.json` of `project`, the directory that Claude Code
    /// starts in, then `~/.claude/settings.json` of the user of `home`. An empty
    /// `project` is the current directory, and its paths are then relative.
    pub fn hooks_disabled_reason(self, home: &Path, project: Option<&Path>) -> Option<String> {
        if self != Agent::ClaudeCode {
            return None;
        }
        let mut paths = Vec::new();
        if let Some(project) = project {
            paths.push(project.join(".claude").join("settings.local.json"));
            paths.push(project.join(self.local_settings_path()));
        }
        paths.push(self.global_settings_path(home));
        for path in paths {
            let Some(settings) = read_to_string(&path)
                .ok()
                .and_then(|text| from_str::<Value>(&text).ok())
            else {
                continue;
            };
            if let Some(Value::Bool(disabled)) = settings.get("disableAllHooks") {
                if !disabled {
                    return None;
                }
                return Some(format!("{} sets disableAllHooks", path.display()));
            }
        }
        None
    }

    /// Why Codex may not run the ggshield hook that the settings of the user of
    /// `home` hold: hooks turned off in `~/.codex/config.toml`, or a ggshield
    /// handler turned off or without an approval. `None` for other agents, or
    /// when each handler has an approval. An approval does not prove that Codex
    /// runs the hook.
    pub fn hook_doubt(self, home: &Path) -> Option<HookDoubt> {
        if self != Agent::Codex {
            return None;
        }
        let config_path = self.config_folder(home).join("config.toml");
        let config: toml::Table = read_to_string(&config_path)
            .ok()
            .and_then(|text| toml::from_str(&text).ok())
            .unwrap_or_default();
        if let Some(reason) = codex_hooks_disabled_reason(&config, &config_path) {
            return Some(HookDoubt::HooksOff(reason));
        }
        let hooks_path = self.global_settings_path(home);
        let handlers = HookSettings::read(self, &hooks_path)
            .ok()?
            .ggshield_handlers();
        let approvals = config
            .get("hooks")
            .and_then(|hooks| hooks.get("state"))
            .and_then(toml::Value::as_table);
        let mut doubt = None;
        for handler in &handlers {
            // Codex names an approval after the path of `hooks.json`, the event,
            // the index of the group and the index of the handler.
            let key = format!(
                "{}:{}:{}:{}",
                hooks_path.display(),
                snake_case(&handler.event),
                handler.group,
                handler.index
            );
            let approval = approvals
                .and_then(|approvals| approvals.get(&key))
                .and_then(toml::Value::as_table);
            let value = |key| approval.and_then(|approval| approval.get(key));
            // Certain, so it comes before a missing approval.
            if value("enabled").and_then(toml::Value::as_bool) == Some(false) {
                return Some(HookDoubt::HandlerOff);
            }
            if value("trusted_hash").is_none() {
                doubt = Some(HookDoubt::NoApproval);
            }
        }
        doubt
    }

    /// The managed settings file of the agent: a machine-wide file whose hooks
    /// the agent runs for every user, without their approval. Root setup writes
    /// the hook there instead of in the settings of each user.
    pub fn managed_settings_path(self) -> Option<PathBuf> {
        match self {
            Agent::Codex => Some(codex_requirements_path()),
            _ => None,
        }
    }

    /// Why the installed agent would ignore its managed settings file, if it
    /// would.
    pub fn managed_hooks_warning(self) -> Option<String> {
        match self {
            Agent::Codex => codex_managed_hooks_warning(),
            _ => None,
        }
    }

    /// Whether the managed settings file at `path` holds a working ggshield
    /// hook.
    pub fn has_managed_hook(self, path: &Path, command: &HookCommand) -> bool {
        read_back_hook(HookSettings::read_managed(self, path), command, path).state
            == HookState::Configured
    }

    /// Adds the ggshield hook that runs `command` to the managed settings file
    /// at `path`, and keeps everything else in the file. The error is a file
    /// that cannot be read, parsed, updated or written.
    pub fn install_managed_hooks(self, path: &Path, command: &HookCommand) -> Result<(), Error> {
        let mut settings = HookSettings::read_managed(self, path)?;
        settings
            .install(command)
            .map_err(|error| error.into_error(path))?;
        settings.write()
    }

    /// Removes the ggshield hook from the global settings file of the user of
    /// `home`, and keeps the other hooks. Returns whether the file held one. A
    /// file that cannot be read or parsed is left alone. The error is a file
    /// that cannot be written.
    pub fn remove_global_hooks(self, home: &Path) -> Result<bool, Error> {
        let Ok(mut settings) = HookSettings::read(self, &self.global_settings_path(home)) else {
            return Ok(false);
        };
        if !settings.remove_ggshield_hooks() {
            return Ok(false);
        }
        settings.write()?;
        Ok(true)
    }

    /// The folder of the agent in the home of its user, whose presence shows
    /// that the agent is installed.
    pub fn config_folder(self, home: &Path) -> PathBuf {
        match self {
            Agent::ClaudeCode => home.join(".claude"),
            Agent::Codex => home.join(".codex"),
            Agent::Copilot => home.join(".copilot"),
            Agent::Cursor => home.join(".cursor"),
            Agent::Grok => match var_os("GROK_HOME").filter(|value| !value.is_empty()) {
                Some(grok_home) => expand_tilde(Path::new(&grok_home), home),
                None => home.join(".grok"),
            },
            Agent::Junie => home.join(".junie"),
            Agent::Kiro => home.join(".kiro"),
            Agent::Vibe => match var_os("VIBE_HOME").filter(|value| !value.is_empty()) {
                Some(vibe_home) => expand_tilde(Path::new(&vibe_home), home),
                None => home.join(".vibe"),
            },
            Agent::Vscode => editor_user_data_dir(home, "Code"),
        }
    }

    /// The hooks that the settings file of the agent must hold, as a template in
    /// which `COMMAND_SLOT` stands for the hook command.
    pub(super) fn settings_template(self) -> Value {
        match self {
            Agent::Cursor => json!({
                "version": 1,
                "hooks": {
                    "beforeSubmitPrompt": [{"command": COMMAND_SLOT}],
                    "preToolUse": [{"command": COMMAND_SLOT}],
                    "postToolUse": [{"command": COMMAND_SLOT}],
                },
            }),
            Agent::Junie => {
                let command = json!({"hooks": [{"type": "command", "command": COMMAND_SLOT}]});
                let mut hooks = Map::new();
                for event in JUNIE_EVENTS {
                    hooks.insert(event.to_owned(), json!([command]));
                }
                json!({"hooks": hooks})
            }
            Agent::Kiro => json!({
                "version": "v1",
                "hooks": [
                    {
                        "name": "ggshield-prompt",
                        "trigger": "UserPromptSubmit",
                        "action": {"type": "command", "command": COMMAND_SLOT},
                    },
                    {
                        "name": "ggshield-pre-tool",
                        "trigger": "PreToolUse",
                        "matcher": KIRO_ALL_TOOLS,
                        "action": {"type": "command", "command": COMMAND_SLOT},
                    },
                    {
                        "name": "ggshield-post-tool",
                        "trigger": "PostToolUse",
                        "matcher": KIRO_ALL_TOOLS,
                        "action": {"type": "command", "command": COMMAND_SLOT},
                    },
                ],
            }),
            Agent::Vibe => json!({
                "hooks": [
                    {
                        "name": "ggshield-pre-tool",
                        "type": "pre_tool",
                        "match": "*",
                        "command": COMMAND_SLOT,
                        "strict": false,
                        "description": "Scan tool inputs for secrets before execution.",
                    },
                    {
                        "name": "ggshield-post-tool",
                        "type": "post_tool",
                        "match": "*",
                        "command": COMMAND_SLOT,
                        "strict": false,
                        "description": "Scan tool outputs for secrets after execution.",
                    },
                ],
            }),
            Agent::ClaudeCode | Agent::Codex | Agent::Copilot | Agent::Grok | Agent::Vscode => {
                let entry = json!([{
                    "matcher": ".*",
                    "hooks": [{"type": "command", "command": COMMAND_SLOT}],
                }]);
                json!({
                    "hooks": {
                        "PreToolUse": entry,
                        "PostToolUse": entry,
                        "UserPromptSubmit": entry,
                    }
                })
            }
        }
    }

    /// Whether the hook is written in the exec form on Windows: the executable
    /// in the command slot and its arguments in `args`.
    pub(super) fn hook_exec_form_on_windows(self) -> bool {
        self == Agent::ClaudeCode
    }
}

/// The ggshield hook that `settings`, read from `path`, holds for `command`, or
/// `Unreadable` with the reason when the settings cannot be read, parsed or
/// updated.
fn read_back_hook(
    settings: Result<HookSettings, Error>,
    command: &HookCommand,
    path: &Path,
) -> HookFileStatus {
    let mut settings = match settings {
        Ok(settings) => settings,
        Err(error) => return HookFileStatus::unreadable(path, Some(error.to_string())),
    };
    let stats = match settings.install(command) {
        Ok(stats) => stats,
        Err(error) => {
            return HookFileStatus::unreadable(path, Some(error.into_error(path).to_string()));
        }
    };
    let state = if stats.missing.is_empty() && stats.foreign.is_empty() {
        HookState::Configured
    } else if stats.configured.is_empty() {
        HookState::NotConfigured
    } else {
        HookState::Partial
    };
    HookFileStatus {
        path: path.to_path_buf(),
        state,
        missing: stats.missing,
        foreign: stats.foreign,
        command: stats.command,
        error: None,
    }
}

/// `event` in snake case, as Codex names it in an approval: `PreToolUse` gives
/// `pre_tool_use`.
fn snake_case(event: &str) -> String {
    let mut name = String::new();
    for (index, character) in event.chars().enumerate() {
        if index > 0 && character.is_ascii_uppercase() {
            name.push('_');
        }
        name.push(character.to_ascii_lowercase());
    }
    name
}

/// The `User` data directory of a VSCode-family editor named `app_name`.
pub fn editor_user_data_dir(home: &Path, app_name: &str) -> PathBuf {
    let base = if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support")
    } else if cfg!(windows) {
        home.join("AppData").join("Roaming")
    } else {
        home.join(".config")
    };
    base.join(app_name).join("User")
}

#[cfg(test)]
mod tests {
    use std::fs::{create_dir_all, write};

    use tempfile::{TempDir, tempdir};
    use yare::parameterized;

    use super::*;
    use crate::utils::test_utils::exclusive;

    /// GIVEN `grok-build`, the current name of Cursor's desktop app
    /// WHEN it is given as an assistant on the command line
    /// THEN it selects Cursor, which keeps its `cursor` id and is shown as Grok Build.
    #[test]
    fn grok_build_is_an_alias_of_cursor() {
        assert_eq!(Agent::from_str("grok-build", false), Ok(Agent::Cursor));
        assert_eq!(Agent::Cursor.name(), "cursor");
        assert_eq!(Agent::Cursor.display_name(), "Grok Build");
        assert_eq!(
            serde_json::to_value(Agent::Cursor).expect("serialized"),
            json!("cursor")
        );
    }

    /// A temporary folder with a ggshield executable, and the hook command that
    /// runs it.
    fn ggshield() -> (TempDir, HookCommand) {
        let folder = tempdir().expect("a temporary folder");
        let executable = folder.path().join("ggshield");
        write(&executable, "").expect("the executable is written");
        let command = HookCommand::new(&executable);
        (folder, command)
    }

    /// The commands of the handlers of `event` in the TOML `text`.
    fn toml_commands(text: &str, event: &str) -> Vec<String> {
        let document: toml::Table = toml::from_str(text).expect("valid TOML");
        let groups = document["hooks"][event]
            .as_array()
            .expect("a list of groups");
        groups
            .iter()
            .flat_map(|group| group["hooks"].as_array().expect("a list of handlers"))
            .map(|handler| handler["command"].as_str().expect("a command").to_owned())
            .collect()
    }

    /// GIVEN no managed settings file
    /// WHEN the Codex hook is installed there
    /// THEN every event runs ggshield, hooks are pinned on, and every user can
    /// read the file.
    #[test]
    fn managed_hooks_create_the_file() {
        let (folder, command) = ggshield();
        let path = folder.path().join("etc-codex").join("requirements.toml");

        Agent::Codex
            .install_managed_hooks(&path, &command)
            .expect("the install succeeds");

        let text = read_to_string(&path).expect("the file is written");
        for event in ["PreToolUse", "PostToolUse", "UserPromptSubmit"] {
            assert_eq!(toml_commands(&text, event), [command.as_str()]);
        }
        assert!(text.contains("[features]\nhooks = true"), "{text}");
        assert!(text.contains("[[hooks.PreToolUse.hooks]]"), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| {
                std::fs::metadata(path)
                    .expect("metadata")
                    .permissions()
                    .mode()
                    & 0o777
            };
            assert_eq!(mode(&path), 0o644);
            assert_eq!(mode(path.parent().expect("a folder")), 0o755);
        }
    }

    /// GIVEN a managed settings folder that other users cannot read
    /// WHEN the Codex hook is installed there
    /// THEN every user can read it.
    #[cfg(unix)]
    #[test]
    fn managed_hooks_open_the_folder_to_every_user() {
        use std::fs::{Permissions, create_dir, metadata, set_permissions};
        use std::os::unix::fs::PermissionsExt;

        let (folder, command) = ggshield();
        let managed = folder.path().join("etc-codex");
        create_dir(&managed).expect("the folder is created");
        set_permissions(&managed, Permissions::from_mode(0o750)).expect("chmod");

        Agent::Codex
            .install_managed_hooks(&managed.join("requirements.toml"), &command)
            .expect("the install succeeds");

        let mode = metadata(&managed).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    /// GIVEN managed settings with a comment, another key and a hook of IT
    /// WHEN the Codex hook is installed there, twice
    /// THEN they stay, the ggshield hook follows the hook of IT, and the second
    /// install changes nothing.
    #[test]
    fn managed_hooks_keep_other_keys_and_are_idempotent() {
        let (folder, command) = ggshield();
        let path = folder.path().join("requirements.toml");
        write(
            &path,
            "# set by IT\n\
             allowed_approval_policies = [\"on-request\"]\n\
             \n\
             [[hooks.PreToolUse]]\n\
             matcher = \"^Bash$\"\n\
             [[hooks.PreToolUse.hooks]]\n\
             type = \"command\"\n\
             command = \"/opt/it/audit.sh\"\n",
        )
        .expect("the file is written");

        Agent::Codex
            .install_managed_hooks(&path, &command)
            .expect("the install succeeds");
        let first = read_to_string(&path).expect("the file is read");
        Agent::Codex
            .install_managed_hooks(&path, &command)
            .expect("the install succeeds");

        assert_eq!(read_to_string(&path).expect("the file is read"), first);
        assert!(first.starts_with("# set by IT\n"), "{first}");
        let document: toml::Table = toml::from_str(&first).expect("valid TOML");
        assert_eq!(
            document["allowed_approval_policies"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(
            toml_commands(&first, "PreToolUse"),
            ["/opt/it/audit.sh", command.as_str()]
        );
        assert_eq!(
            document["hooks"]["PreToolUse"][0]["matcher"].as_str(),
            Some("^Bash$")
        );
    }

    /// GIVEN managed settings whose `features` turn hooks off
    /// WHEN the Codex hook is installed there
    /// THEN hooks are pinned on and the other features stay.
    #[test]
    fn managed_hooks_pin_hooks_in_an_existing_features_table() {
        let (folder, command) = ggshield();
        let path = folder.path().join("requirements.toml");
        write(&path, "[features]\nhooks = false\nunified_exec = false\n")
            .expect("the file is written");

        Agent::Codex
            .install_managed_hooks(&path, &command)
            .expect("the install succeeds");

        let document: toml::Table =
            toml::from_str(&read_to_string(&path).expect("the file is read")).expect("TOML");
        assert_eq!(document["features"]["hooks"].as_bool(), Some(true));
        assert_eq!(document["features"]["unified_exec"].as_bool(), Some(false));
    }

    /// GIVEN managed settings that are not valid TOML, or whose `features` is not
    /// a table
    /// WHEN the Codex hook is installed there
    /// THEN the install fails and the file is left alone.
    #[yare::parameterized(
        malformed = { "[[hooks]\n" },
        features_not_a_table = { "features = \"x\"\n" },
    )]
    fn managed_hooks_leave_an_unusable_file_alone(content: &str) {
        let (folder, command) = ggshield();
        let path = folder.path().join("requirements.toml");
        write(&path, content).expect("the file is written");

        let result = Agent::Codex.install_managed_hooks(&path, &command);

        assert!(result.is_err());
        assert_eq!(read_to_string(&path).expect("the file is read"), content);
    }

    /// GIVEN managed settings whose ggshield no longer exists
    /// WHEN their hook is read back
    /// THEN it is not configured.
    #[test]
    fn a_dead_managed_hook_is_not_configured() {
        let (folder, command) = ggshield();
        let path = folder.path().join("requirements.toml");
        write(
            &path,
            "[[hooks.PreToolUse]]\n\
             matcher = \".*\"\n\
             [[hooks.PreToolUse.hooks]]\n\
             type = \"command\"\n\
             command = \"/gone/ggshield secret scan ai-hook\"\n",
        )
        .expect("the file is written");

        let hook = read_back_hook(
            HookSettings::read_managed(Agent::Codex, &path),
            &command,
            &path,
        );

        assert_eq!(hook.state, HookState::NotConfigured);
    }

    /// GIVEN a user hooks.json whose ggshield hook runs for one event of three
    /// WHEN its hook is read back
    /// THEN it is partial and names the command.
    #[test]
    fn a_hook_for_some_events_is_partial() {
        let (home, command) = ggshield();
        let path = Agent::Codex.global_settings_path(home.path());
        create_dir_all(path.parent().expect("a folder")).expect("the folder is created");
        let entry =
            json!([{"matcher": ".*", "hooks": [{"type": "command", "command": command.as_str()}]}]);
        write(&path, json!({"hooks": {"PreToolUse": entry}}).to_string())
            .expect("the file is written");

        let status = Agent::Codex.read_hook_file_status(home.path(), None, &command);

        assert_eq!(status.state, HookState::Partial);
        assert_eq!(status.command.as_deref(), Some(command.as_str()));
    }

    /// GIVEN a Junie config.json holding the ggshield hook on UserPromptSubmit and
    /// PreToolUse only, as earlier versions wrote it, and a hook of the user
    /// WHEN its status is read, then the hook is installed again
    /// THEN the hook reads as partial, and the install adds it on PostToolUse,
    /// keeps the other hooks and makes the hook complete.
    #[test]
    fn installing_again_adds_the_junie_post_tool_use_hook() {
        let (home, command) = ggshield();
        let path = Agent::Junie.global_settings_path(home.path());
        create_dir_all(path.parent().expect("a folder")).expect("the folder is created");
        let ggshield = json!([{"hooks": [{"type": "command", "command": command.as_str()}]}]);
        let audit = json!([{"hooks": [{"type": "command", "command": "/opt/it/audit.sh"}]}]);
        write(
            &path,
            json!({"hooks": {"UserPromptSubmit": ggshield, "PreToolUse": ggshield, "Stop": audit}})
                .to_string(),
        )
        .expect("the file is written");

        let before = Agent::Junie.read_hook_file_status(home.path(), None, &command);
        // `install_global_hooks` without `mark_configured`, which writes to the
        // process's own ggshield cache.
        let mut settings = HookSettings::read(Agent::Junie, &path).expect("the file is read");
        settings.install(&command).expect("the install succeeds");
        settings.write().expect("the file is written");
        let after = Agent::Junie.read_hook_file_status(home.path(), None, &command);

        assert_eq!(before.state, HookState::Partial);
        assert_eq!(after.state, HookState::Configured);
        let config: Value =
            from_str(&read_to_string(&path).expect("the file is read")).expect("JSON");
        assert_eq!(
            config["hooks"],
            json!({
                "UserPromptSubmit": ggshield,
                "PreToolUse": ggshield,
                "PostToolUse": ggshield,
                "Stop": audit,
            })
        );
    }

    /// GIVEN a user hooks.json with the ggshield hook, next to another hook in
    /// the same group and in another event
    /// WHEN the ggshield hook is removed
    /// THEN only the ggshield handlers leave the file.
    #[test]
    fn removing_the_user_hook_keeps_the_other_hooks() {
        let (home, command) = ggshield();
        Agent::Codex
            .install_global_hooks(home.path(), &command)
            .expect("the install succeeds");
        let path = Agent::Codex.global_settings_path(home.path());
        let mut config: Value =
            from_str(&read_to_string(&path).expect("the file is read")).expect("JSON");
        let audit = json!({"type": "command", "command": "/opt/it/audit.sh"});
        config["hooks"]["PreToolUse"][0]["hooks"]
            .as_array_mut()
            .expect("a list of handlers")
            .push(audit.clone());
        config["hooks"]["Stop"] = json!([{"hooks": [audit]}]);
        write(&path, config.to_string()).expect("the file is written");

        assert!(
            Agent::Codex
                .remove_global_hooks(home.path())
                .expect("removed")
        );

        let config: Value =
            from_str(&read_to_string(&path).expect("the file is read")).expect("JSON");
        assert_eq!(
            config["hooks"],
            json!({
                "PreToolUse": [{"matcher": ".*", "hooks": [audit]}],
                "Stop": [{"hooks": [audit]}],
            })
        );
        assert!(
            !Agent::Codex
                .remove_global_hooks(home.path())
                .expect("nothing to remove")
        );
    }

    /// GIVEN a home without Grok settings, first with no `GROK_HOME` and then
    /// with one
    /// WHEN the Grok hook is installed
    /// THEN it is a file of its own under `hooks` in Grok's folder, with one
    /// Claude-style matcher group per event.
    #[test]
    fn grok_hooks_go_in_a_file_of_their_own_in_the_grok_folder() {
        let _guard = exclusive();
        let (home, command) = ggshield();
        let previous = std::env::var_os("GROK_HOME");
        let custom = home.path().join("custom-grok");
        for (grok_home, folder) in [
            (None, home.path().join(".grok")),
            (Some(&custom), custom.clone()),
        ] {
            unsafe {
                match grok_home {
                    Some(value) => std::env::set_var("GROK_HOME", value),
                    None => std::env::remove_var("GROK_HOME"),
                }
            }
            let path = Agent::Grok.global_settings_path(home.path());
            let installed = Agent::Grok.install_global_hooks(home.path(), &command);
            unsafe { std::env::remove_var("GROK_HOME") };

            installed.expect("the install succeeds");
            assert_eq!(path, folder.join("hooks").join("ggshield.json"));
            let config: Value =
                from_str(&read_to_string(&path).expect("the file is read")).expect("JSON");
            let group = json!([{"matcher": ".*",
                                "hooks": [{"type": "command", "command": command.as_str()}]}]);
            for event in ["PreToolUse", "PostToolUse", "UserPromptSubmit"] {
                assert_eq!(config["hooks"][event], group, "{event}");
            }
        }
        if let Some(value) = previous {
            unsafe { std::env::set_var("GROK_HOME", value) };
        }
    }

    /// Writes `content` to `path`, creating its folder.
    fn write_file(path: &Path, content: &str) {
        create_dir_all(path.parent().expect("a folder")).expect("the folder is created");
        write(path, content).expect("the file is written");
    }

    /// GIVEN `disableAllHooks` in the local and the shared settings of a project
    /// and in the settings of the user
    /// WHEN Claude Code is asked whether a setting turns its hooks off
    /// THEN the most specific file that sets it wins, even when it sets false,
    /// and the settings of the user count alone without a project.
    #[parameterized(
        local_false_wins = { Some("false"), Some("true"), "true", true, None },
        shared_true = { None, Some("true"), "false", true, Some("project/.claude/settings.json") },
        user_true = { None, None, "true", true, Some("home/.claude/settings.json") },
        no_project = { Some("false"), None, "true", false, Some("home/.claude/settings.json") },
    )]
    fn the_most_specific_setting_turns_hooks_off(
        local: Option<&str>,
        shared: Option<&str>,
        user: &str,
        with_project: bool,
        expected: Option<&str>,
    ) {
        let root = tempdir().expect("a temporary folder");
        let home = root.path().join("home");
        let project = root.path().join("project");
        let setting = |value: &str| format!("{{\"disableAllHooks\": {value}}}");
        if let Some(value) = local {
            write_file(
                &project.join(".claude/settings.local.json"),
                &setting(value),
            );
        }
        if let Some(value) = shared {
            write_file(&project.join(".claude/settings.json"), &setting(value));
        }
        write_file(&home.join(".claude/settings.json"), &setting(user));

        let project = if with_project {
            Some(project.as_path())
        } else {
            None
        };
        let reason = Agent::ClaudeCode.hooks_disabled_reason(&home, project);

        assert_eq!(
            reason,
            expected
                .map(|path| path.split('/').collect::<PathBuf>())
                .map(|path| format!("{} sets disableAllHooks", root.path().join(path).display()))
        );
    }

    /// GIVEN a project whose Codex settings hold the hook for one event
    /// WHEN the hook of the project is read back
    /// THEN the status names the file and the missing events.
    #[test]
    fn the_hook_of_a_project_is_read_back() {
        let (project, command) = ggshield();
        let ggshield =
            json!([{"matcher": ".*", "hooks": [{"type": "command", "command": command.as_str()}]}]);
        let path = project.path().join(".codex").join("hooks.json");
        write_file(
            &path,
            &json!({"hooks": {"PreToolUse": ggshield}}).to_string(),
        );

        let status = Agent::Codex.project_hook_file_status(project.path(), &command);

        assert_eq!(status.path, path);
        assert_eq!(status.state, HookState::Partial);
        assert_eq!(status.missing, ["PostToolUse", "UserPromptSubmit"]);
        assert_eq!(status.error, None);
    }

    /// GIVEN a settings file that is not valid JSON
    /// WHEN its hook is read back
    /// THEN it is unreadable, and the error names the file.
    #[test]
    fn an_invalid_settings_file_is_unreadable_with_the_reason() {
        let (home, command) = ggshield();
        let path = Agent::ClaudeCode.global_settings_path(home.path());
        write_file(&path, "{oops");

        let status = Agent::ClaudeCode.hook_file_status(home.path(), Some(&command));

        assert_eq!(status.state, HookState::Unreadable);
        let error = status.error.expect("a reason");
        assert!(
            error.starts_with(&format!("Failed to parse {}: ", path.display())),
            "{error}"
        );
    }

    /// GIVEN the Codex hook in `hooks.json`, and the approvals that `config.toml`
    /// records
    /// WHEN Codex is asked why it may not run the hook
    /// THEN a hook with an approval of each handler gets no doubt, a missing
    /// approval is told apart from a handler turned off, and the latter wins.
    #[parameterized(
        every_handler_approved = { &["pre_tool_use", "post_tool_use", "user_prompt_submit"], false, None },
        one_approval_missing = { &["pre_tool_use", "post_tool_use"], false, Some(HookDoubt::NoApproval) },
        one_approval_turned_off = {
            &["pre_tool_use", "post_tool_use", "user_prompt_submit"],
            true,
            Some(HookDoubt::HandlerOff)
        },
        one_missing_and_one_turned_off = {
            &["pre_tool_use", "user_prompt_submit"],
            true,
            Some(HookDoubt::HandlerOff)
        },
    )]
    fn the_approval_of_the_codex_hook(
        events: &[&str],
        last_turned_off: bool,
        expected: Option<HookDoubt>,
    ) {
        let (home, command) = ggshield();
        Agent::Codex
            .install_global_hooks(home.path(), &command)
            .expect("the install succeeds");
        let hooks = Agent::Codex.global_settings_path(home.path());
        // toml_edit quotes the keys, whatever the characters of the path.
        let mut state = toml_edit::Table::new();
        for (index, event) in events.iter().enumerate() {
            let mut approval = toml_edit::Table::new();
            let enabled = !(last_turned_off && index + 1 == events.len());
            approval.insert("enabled", toml_edit::value(enabled));
            approval.insert("trusted_hash", toml_edit::value("sha256:00"));
            state.insert(
                &format!("{}:{event}:0:0", hooks.display()),
                toml_edit::Item::Table(approval),
            );
        }
        let mut config = toml_edit::DocumentMut::new();
        config["hooks"] = toml_edit::Item::Table(toml_edit::Table::new());
        config["hooks"]["state"] = toml_edit::Item::Table(state);
        write_file(
            &home.path().join(".codex").join("config.toml"),
            &config.to_string(),
        );

        let doubt = Agent::Codex.hook_doubt(home.path());

        assert_eq!(doubt, expected);
    }

    /// GIVEN the Codex hook, and a `config.toml` that turns hooks off
    /// WHEN Codex is asked why it may not run the hook
    /// THEN the doubt names the setting, whatever the approvals.
    #[test]
    fn hooks_turned_off_come_before_the_approvals() {
        let (home, command) = ggshield();
        Agent::Codex
            .install_global_hooks(home.path(), &command)
            .expect("the install succeeds");
        let config = home.path().join(".codex").join("config.toml");
        write_file(&config, "[features]\nhooks = false\n");

        let doubt = Agent::Codex.hook_doubt(home.path());

        assert_eq!(
            doubt,
            Some(HookDoubt::HooksOff(format!(
                "Codex may not run hooks: {} sets [features] hooks = false",
                config.display()
            )))
        );
    }
}
