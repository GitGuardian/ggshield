pub mod ai_hook;
pub mod config;
pub mod docset;

use clap::{Args, Subcommand};

use crate::subcommands::secret::scan::config::SecretScanArgs;
use crate::subcommands::secret::scan::docset::SecretScanDocsetArgs;

/// The arguments of `ggshield secret scan`. Its options are also accepted after the
/// scan command, as Python accepts them on both.
#[derive(Debug, Args)]
pub struct SecretScanCommand {
    #[command(flatten)]
    pub args: SecretScanArgs,
    #[command(subcommand)]
    pub command: SecretScanSubcommand,
}

/// The subcommands of `ggshield secret scan`.
#[derive(Debug, Subcommand)]
pub enum SecretScanSubcommand {
    Docset(SecretScanDocsetArgs),
}
