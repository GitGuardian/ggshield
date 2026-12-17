pub mod create;
pub mod plant;

use clap::{Args, Subcommand};

use crate::subcommands::honeytoken::create::CreateArgs;
use crate::subcommands::honeytoken::plant::PlantArgs;

/// The arguments of `ggshield honeytoken`. A subcommand is required: `ggshield
/// honeytoken` and the subcommands that only Python has fail the parse and go to
/// Python, as does `ggshield honeytoken --help`.
#[derive(Debug, Args)]
pub struct HoneytokenCommand {
    #[command(subcommand)]
    pub command: HoneytokenSubcommand,
}

/// The `honeytoken` commands that run in Rust. The others go to Python.
#[derive(Debug, Subcommand)]
pub enum HoneytokenSubcommand {
    /// Command to create a honeytoken.
    ///
    /// The prerequisites to use this command are the following:
    ///
    /// - you have the necessary permissions as a user (for now, Honeytoken is restricted to
    ///   users with a "Manager" access level),
    ///
    /// - the personal access token used by ggshield has the `honeytokens:write` scope.
    #[command(verbatim_doc_comment)]
    Create(CreateArgs),
    /// Detect endpoint intrusion by planting a honeytoken on this machine.
    ///
    /// Honeytokens deployed are fully synchronized with the GitGuardian platform.
    /// Apply the desired on-disk state: write/refresh the decoy for `write` entries
    /// (an AWS credentials profile under `~/.aws/`, or a kubeconfig context under
    /// `~/.kube/`), remove it for `delete` (revoked) entries — preserving any other
    /// profiles/contexts the user already has. ggshield never revokes a honeytoken;
    /// it only reports placement status.
    ///
    /// Authorize with the `honeytokens:write` scope.
    #[command(verbatim_doc_comment)]
    Plant(PlantArgs),
}
