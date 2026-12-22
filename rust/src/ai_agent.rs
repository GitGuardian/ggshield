//! The AI coding assistants that ggshield installs its AI hook for, and their
//! hook settings files.

mod agent;
mod hook_checks;
mod hook_command;
mod managed;
mod settings;
mod status;

pub use crate::ai_agent::agent::{
    Agent, HookDoubt, HookFileStatus, HookState, InstalledHook, SettingsFormat,
    editor_user_data_dir,
};
pub use crate::ai_agent::hook_checks::{
    PENDING_CHECK_FILENAME, PROBE_ENV_VAR, PROBE_REPORT_PREFIX, PendingCheck, RECEIPT_FILENAME,
    VerifyReceipt,
};
pub use crate::ai_agent::hook_command::{HookCommand, hook_command};
pub use crate::ai_agent::settings::{
    AgentSettingsError, HookSettings, InstallationStats, to_ascii_json,
};
pub use crate::ai_agent::status::{HookStatus, mark_configured, read_status};
