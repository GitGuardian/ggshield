//! The AI coding assistants and what ggshield knows of each.

use std::env::var_os;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ai_agent::{HookCommand, HookSettings, InstallationStats, mark_configured};
use crate::error::Error;
use crate::utils::expand_tilde;

/// The value of a template that stands for the hook command. It is replaced
/// while the template is merged into a settings file.
pub(super) const COMMAND_SLOT: &str = "<COMMAND>";

/// The events that Junie runs the hook for.
const JUNIE_EVENTS: [&str; 2] = ["UserPromptSubmit", "PreToolUse"];

/// The matcher of Kiro that matches every tool.
const KIRO_ALL_TOOLS: &str = ".*";

/// An AI coding assistant that runs the ggshield AI hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Agent {
    ClaudeCode,
    Codex,
    Copilot,
    Cursor,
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

/// The ggshield hook found in the global settings file of an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledHook {
    /// Whether every event the agent needs runs a ggshield command.
    pub hooks_installed: bool,
    /// The ggshield command found in the file, if any.
    pub hooks_command: Option<String>,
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
    pub const ALL: [Agent; 8] = [
        Agent::Vibe,
        Agent::Cursor,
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
            Agent::Cursor => "Cursor",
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
            Agent::Kiro => Some(
                "Kiro loads hooks when a session starts: restart Kiro, or open a new chat, for \
                 these to take effect. The Kiro CLI reads this file in v3 mode only (kiro-cli \
                 --v3); older sessions take their hooks from the agent configuration instead.",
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

    /// Reads back the ggshield hook of the global settings file of the user of
    /// `home`. A file that cannot be read, parsed or updated holds no hook.
    pub fn installed_hook(self, home: &Path, command: &HookCommand) -> InstalledHook {
        let not_installed = InstalledHook {
            hooks_installed: false,
            hooks_command: None,
        };
        let Ok(mut settings) = HookSettings::read(self, &self.global_settings_path(home)) else {
            return not_installed;
        };
        let Ok(stats) = settings.install(command) else {
            return not_installed;
        };
        InstalledHook {
            hooks_installed: stats.missing.is_empty() && stats.foreign.is_empty(),
            hooks_command: stats.command,
        }
    }

    /// The folder whose presence shows that the agent is installed.
    fn config_folder(self, home: &Path) -> PathBuf {
        match self {
            Agent::ClaudeCode => home.join(".claude"),
            Agent::Codex => home.join(".codex"),
            Agent::Copilot => home.join(".copilot"),
            Agent::Cursor => home.join(".cursor"),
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
            Agent::ClaudeCode | Agent::Codex | Agent::Copilot | Agent::Vscode => {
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

/// The `User` data directory of a VSCode-family editor named `app_name`.
fn editor_user_data_dir(home: &Path, app_name: &str) -> PathBuf {
    let base = if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support")
    } else if cfg!(windows) {
        home.join("AppData").join("Roaming")
    } else {
        home.join(".config")
    };
    base.join(app_name).join("User")
}
