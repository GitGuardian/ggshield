//! `ggshield honeytoken create`: creates a honeytoken and shows its token, or adds
//! it to a file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{ArgAction, ArgMatches, Args, ValueEnum};
use gg_fs::metadata;
use gitguardian_api::api::v1::honeytoken::CreateHoneytoken;
use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_api::models::honeytoken::Honeytoken;
use gitguardian_api::models::honeytoken::r#type::HoneytokenType;
use gitguardian_client::Error as ClientError;

use crate::cli::{CommandInfo, usage_error};
use crate::config::Sources;
use crate::error::{Cause, Error};
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::output::Output;
use crate::subcommands::build_config_and_services;
use crate::telemetry::Telemetry;
use crate::utils::{FileAccess, has_access, random_string};

/// The characters of the random part of a generated name.
const NAME_CHARACTERS: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The number of random characters in a generated name.
const NAME_RANDOM_LENGTH: usize = 8;

/// The line break of the lines added to the `--output` file.
const LINE_BREAK: &str = if cfg!(windows) { "\r\n" } else { "\n" };

/// What the workspace and the token need when the API refuses the creation.
const PERMISSIONS_HELP: [&str; 5] = [
    "ggshield does not have permissions to create honeytokens on your workspace. Make sure \
     that:",
    "- the honeytoken module is enabled for your GitGuardian workspace,",
    "- you have the necessary permissions as a user,",
    "- the personal access token used by ggshield has the `honeytokens:write` scope.",
    "To learn more, visit https://docs.gitguardian.com/honeytoken/getting-started.",
];

/// The options of `ggshield honeytoken create`.
#[derive(Debug, Args)]
pub struct CreateArgs {
    /// Specify a name for your honeytoken. If this option is not provided, a unique
    /// name will be generated with a `ggshield-` prefix.
    #[arg(long)]
    name: Option<String>,
    /// Specify the type of honeytoken that you want to create. (For now only AWS
    /// honeytokens are supported)
    #[arg(long = "type", value_enum)]
    honeytoken_type: TypeArg,
    /// Add a description to your honeytoken (250 characters max).
    #[arg(long)]
    description: Option<String>,
    /// Specify a filename to append your honeytoken directly to the content of this
    /// file. If the file does not exist, it will be created.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// The values of `--type`.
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

/// Runs `ggshield honeytoken create` and returns its exit code.
pub fn run(
    args: CreateArgs,
    matches: ArgMatches,
    command: CommandInfo,
) -> Result<ExitCode, Failure> {
    ExitCodePolicy::default().apply(run_command(args, matches, &command))
}

/// Creates a honeytoken, and prints its token or adds it to the `--output` file.
fn run_command(
    args: CreateArgs,
    matches: ArgMatches,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    let (config, services) = build_config_and_services(&Sources::load(matches)?)?;
    if let Some(path) = &args.output {
        check_output_file(path)?;
    }
    let name = match args.name {
        Some(name) if !name.is_empty() => name,
        _ => format!(
            "ggshield-{}",
            random_string(NAME_CHARACTERS, NAME_RANDOM_LENGTH)?
        ),
    };
    let telemetry = Telemetry::new(command, &config);
    let client = services.api_client(&config, &telemetry).build()?;
    let request = CreateHoneytoken {
        name,
        honeytoken_type: args.honeytoken_type.into(),
        description: args.description,
    };
    let honeytoken = client.send(&request).map_err(creation_error)?;

    show_token(
        &honeytoken,
        args.honeytoken_type,
        args.output,
        &Output::new(None),
    )?;
    Ok(ExitCode::Success)
}

/// Prints the token, or adds it to `file` and prints where to find it. If the file
/// cannot be written, the token is printed before the error.
fn show_token(
    honeytoken: &Honeytoken,
    honeytoken_type: TypeArg,
    file: Option<PathBuf>,
    stdout: &Output,
) -> Result<(), Error> {
    let token = token_entries(honeytoken, honeytoken_type);
    let Some(file) = file else {
        return stdout.text(&token_block(&token, honeytoken));
    };
    let message = format!(
        "Your honeytoken has been created successfully in {}\n{}",
        file.display(),
        workspace_line(honeytoken)
    );
    if let Err(error) = Output::from_file_to_append(file).text(&file_lines(&token)) {
        stdout.text(&token_block(&token, honeytoken))?;
        return Err(error);
    }
    stdout.text(&message)
}

/// Fails with a usage error if `path` is a directory, an existing file that the user
/// may not read or write, or a new file in a folder that is missing or not writable.
fn check_output_file(path: &Path) -> Result<(), Error> {
    let problem = match metadata(path) {
        Ok(metadata) if metadata.is_dir() => "is a directory",
        Ok(_) if !has_access(path, FileAccess::Read) => "is not readable",
        Ok(_) if !has_access(path, FileAccess::Write) => "is not writable",
        Ok(_) => return Ok(()),
        Err(_) => match folder_problem(path) {
            Some(problem) => problem,
            None => return Ok(()),
        },
    };
    Err(usage_error(
        &["honeytoken", "create"],
        format!(
            "Invalid value for '-o' / '--output': File '{}' {problem}.",
            path.display()
        ),
    ))
}

/// Returns what prevents creating the file `path` in its folder, if anything.
/// Windows ignores the read-only attribute of a folder, so the folder is not
/// checked for writing there.
fn folder_problem(path: &Path) -> Option<&'static str> {
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    if !metadata(folder).is_ok_and(|metadata| metadata.is_dir()) {
        Some("is in a folder that does not exist")
    } else if cfg!(unix) && !has_access(folder, FileAccess::Write) {
        Some("is in a folder that is not writable")
    } else {
        None
    }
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

/// Returns the fields of the token, named `<type>_<field>` in lower case, sorted
/// by name.
fn token_entries(honeytoken: &Honeytoken, honeytoken_type: TypeArg) -> BTreeMap<String, &str> {
    honeytoken
        .token
        .iter()
        .map(|(field, value)| {
            let name = format!("{}_{field}", honeytoken_type.as_str()).to_lowercase();
            (name, value.as_str())
        })
        .collect()
}

/// Returns the token and where to find the honeytoken, as shown without
/// `--output`.
fn token_block(token: &BTreeMap<String, &str>, honeytoken: &Honeytoken) -> String {
    let lines: Vec<String> = token
        .iter()
        .map(|(name, value)| format!("{name} = {value}"))
        .collect();
    format!(
        "Your honeytoken has been created successfully.\n\
         You can now paste it into your code. We recommend that you place it in one \
         unique place.\n\
         -------------------------------\n\
         {}\n\
         -------------------------------\n\
         {}",
        lines.join("\n"),
        workspace_line(honeytoken)
    )
}

/// Returns the line that tells where to find the honeytoken, with a final line break.
fn workspace_line(honeytoken: &Honeytoken) -> String {
    format!(
        "Your honeytoken #{} \"{}\" is accessible in your workspace: {}\n",
        honeytoken.id, honeytoken.name, honeytoken.gitguardian_url
    )
}

/// Returns the token as the `--output` file receives it: one `name=value` line per
/// field.
fn file_lines(token: &BTreeMap<String, &str>) -> String {
    token
        .iter()
        .map(|(name, value)| format!("{name}={value}{LINE_BREAK}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HONEYTOKEN: &str = r#"{
        "id": "d45a123f-b15d-4fea-abf6-ff2a8479de5b",
        "name": "test-honeytoken",
        "description": null,
        "created_at": "2026-12-16T10:00:00Z",
        "gitguardian_url": "https://dashboard.example.com/honeytokens/1",
        "status": "active",
        "triggered_at": null,
        "revoked_at": null,
        "open_events_count": 0,
        "type": "AWS",
        "creator_id": 1,
        "revoker_id": null,
        "creator_api_token_id": null,
        "revoker_api_token_id": null,
        "token": {"access_token_id": "test-key-id", "secret_key": "test-secret-key"},
        "tags": []
    }"#;

    /// GIVEN an output file that cannot be written after the honeytoken is created
    /// WHEN the token is shown
    /// THEN the token is printed before the error, so that it is not lost.
    #[test]
    fn a_failed_write_prints_the_token() {
        let folder = tempfile::tempdir().expect("tempdir");
        let printed = folder.path().join("stdout.txt");
        let honeytoken: Honeytoken = serde_json::from_str(HONEYTOKEN).expect("honeytoken");

        let result = show_token(
            &honeytoken,
            TypeArg::Aws,
            Some(folder.path().join("missing").join("honeytoken.env")),
            &Output::new(Some(printed.clone())),
        );

        assert!(result.is_err());
        let printed = std::fs::read_to_string(printed).expect("printed text");
        assert!(printed.contains("aws_secret_key = test-secret-key"));
        assert!(!printed.contains("created successfully in"));
    }
}
