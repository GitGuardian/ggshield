//! The AI coding assistants that ggshield installs its AI hook for, and their
//! hook settings files.

mod agent;
mod hook_command;
mod managed;
mod settings;
mod status;

pub use crate::ai_agent::agent::{Agent, InstalledHook, SettingsFormat};
pub use crate::ai_agent::hook_command::{HookCommand, hook_command};
pub use crate::ai_agent::settings::{AgentSettingsError, HookSettings, InstallationStats};
pub use crate::ai_agent::status::mark_configured;
