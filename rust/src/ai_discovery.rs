//! Discovery of the AI agents of the machine and of the MCP servers they
//! configure, as `ai discover` reports it to GitGuardian.

pub mod agent_files;
pub mod cache;
pub mod claude_code;
mod codex;
pub mod configuration;
pub mod cursor;
mod discovery;
mod junie;
pub mod kiro;
pub mod python_text;
mod user;
mod vibe;
mod vscode;

pub use discovery::discover;
