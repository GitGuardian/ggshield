pub mod discover;

use clap::{Args, Subcommand};

use crate::subcommands::ai::discover::DiscoverArgs;

/// The arguments of `ggshield ai`. A subcommand is required: `ggshield ai` and
/// `ggshield ai --help` fail the parse and go to Python.
#[derive(Debug, Args)]
pub struct AiCommand {
    #[command(subcommand)]
    pub command: AiSubcommand,
}

/// The `ai` commands.
#[derive(Debug, Subcommand)]
pub enum AiSubcommand {
    /// Discover MCP servers and their configuration.
    ///
    /// Parses configuration files from supported assistants.
    ///
    /// Examples:
    ///   ggshield ai discover
    ///   ggshield ai discover --json
    ///   ggshield ai discover --history
    #[command(verbatim_doc_comment)]
    Discover(DiscoverArgs),
}
