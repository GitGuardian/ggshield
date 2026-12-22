pub mod create;
pub mod create_with_context;
pub mod plant;

use std::path::Path;

use clap::{Args, Subcommand, ValueEnum};
use gg_fs::Metadata;
use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_api::models::honeytoken::r#type::HoneytokenType;
use gitguardian_client::Error as ClientError;

use crate::cli::usage_error;
use crate::error::{Cause, Error};
use crate::subcommands::honeytoken::create::CreateArgs;
use crate::subcommands::honeytoken::create_with_context::CreateWithContextArgs;
use crate::subcommands::honeytoken::plant::PlantArgs;
use crate::utils::{FileAccess, has_access, random_string};

/// The characters of the random part of a generated name.
const NAME_CHARACTERS: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The number of random characters in a generated name.
const NAME_RANDOM_LENGTH: usize = 8;

/// What the workspace and the token need when the API refuses the creation.
const PERMISSIONS_HELP: [&str; 5] = [
    "ggshield does not have permissions to create honeytokens on your workspace. Make sure \
     that:",
    "- the honeytoken module is enabled for your GitGuardian workspace,",
    "- you have the necessary permissions as a user,",
    "- the personal access token used by ggshield has the `honeytokens:write` scope.",
    "To learn more, visit https://docs.gitguardian.com/honeytoken/getting-started.",
];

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
    /// Create a honeytoken within a context.
    ///
    /// The context is a realistic file in which your honeytoken is inserted.
    /// Adding your honeytoken within a relevant context makes it look more credible.
    ///
    /// The prerequisites to use this command are the following:
    ///
    /// - you have the necessary permissions as a user (for now, Honeytoken is
    ///   restricted to users with a "Manager" access level),
    ///
    /// - the personal access token used by ggshield has the `honeytokens:write`
    ///   scope.
    #[command(verbatim_doc_comment)]
    CreateWithContext(CreateWithContextArgs),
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

/// The values of `--type` of the commands that create a honeytoken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TypeArg {
    #[value(name = "AWS")]
    Aws,
}

impl TypeArg {
    /// The name of the type, as the API writes it.
    fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "AWS",
        }
    }
}

impl From<TypeArg> for HoneytokenType {
    fn from(honeytoken_type: TypeArg) -> Self {
        match honeytoken_type {
            TypeArg::Aws => Self::Aws,
        }
    }
}

/// Returns `name`, or a unique name with a `ggshield-` prefix when it is missing or
/// empty.
fn name_or_generated(name: Option<String>) -> Result<String, Error> {
    match name {
        Some(name) if !name.is_empty() => Ok(name),
        _ => Ok(format!(
            "ggshield-{}",
            random_string(NAME_CHARACTERS, NAME_RANDOM_LENGTH)?
        )),
    }
}

/// Returns why the existing file `path` cannot be an `--output` file, if it cannot.
fn existing_file_problem(path: &Path, metadata: &Metadata) -> Option<&'static str> {
    if metadata.is_dir() {
        Some("is a directory")
    } else if !has_access(path, FileAccess::Read) {
        Some("is not readable")
    } else if !has_access(path, FileAccess::Write) {
        Some("is not writable")
    } else {
        None
    }
}

/// Returns the usage error of `ggshield honeytoken <subcommand>` for an `--output`
/// file that has `problem`.
fn output_usage_error(subcommand: &str, path: &Path, problem: &str) -> Error {
    usage_error(
        &["honeytoken", subcommand],
        format!(
            "Invalid value for '-o' / '--output': File '{}' {problem}.",
            path.display()
        ),
    )
}

/// Returns the error of a failed creation, with the permissions help for a refusal
/// that is not about the IP allowlist.
fn creation_error(error: ClientError) -> Error {
    match error {
        ClientError::Api(error @ ApiError::Status { status, .. }) => {
            let detail = error.detail().unwrap_or_default().into_owned();
            let refused = status == StatusCode::FORBIDDEN && !detail.contains("allowlist");
            let mut error = Error::from(Cause::ApiClient(ClientError::Api(ApiError::Status {
                status,
                detail,
            })));
            if refused {
                for line in PERMISSIONS_HELP {
                    error = error.context(line);
                }
            }
            error
        }
        error => Cause::ApiClient(error).into(),
    }
}
