pub mod scan;

use clap::{Args, Subcommand};

use crate::subcommands::secret::scan::SecretScanCommand;

/// The arguments of `ggshield secret`.
#[derive(Debug, Args)]
pub struct SecretCommand {
    #[command(subcommand)]
    pub command: SecretSubcommand,
}

/// The subcommands of `ggshield secret`.
#[derive(Debug, Subcommand)]
pub enum SecretSubcommand {
    Scan(SecretScanCommand),
}
