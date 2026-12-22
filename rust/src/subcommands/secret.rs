pub mod ignore;
pub mod scan;

use clap::{Args, Subcommand};

use crate::subcommands::secret::ignore::IgnoreArgs;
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
    /// Ignore some secrets.
    ///
    /// The command adds the ignored secrets to the `secret.ignored_matches` section of
    /// your local configuration file. If no local configuration file is found, a
    /// `.gitguardian.yaml` file is created.
    Ignore(IgnoreArgs),
    Scan(SecretScanCommand),
}
