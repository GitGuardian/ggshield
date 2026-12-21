//! `ggshield honeytoken create-with-context`: creates a honeytoken inside a
//! realistic file that the API writes, and saves that file.

use std::env::current_dir;
use std::fs::read_dir;
use std::path::{Component, Path, PathBuf};

use clap::{ArgAction, ArgMatches, Args};
use gg_fs::metadata;
use gitguardian_api::api::v1::honeytoken_with_context::CreateHoneytokenWithContext;
use gitguardian_api::models::honeytoken::HoneytokenWithContext;
use indexmap::IndexMap;

use crate::cli::CommandInfo;
use crate::config::Sources;
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::output::Output;
use crate::subcommands::build_config_and_services;
use crate::subcommands::honeytoken::{
    TypeArg, creation_error, existing_file_problem, name_or_generated, output_usage_error,
};
use crate::telemetry::Telemetry;

/// How many folders deep the extensions of the project are counted.
const EXTENSIONS_DEPTH: usize = 3;

/// How many of the most common extensions of the project are sent.
const EXTENSIONS_SENT: usize = 3;

/// The options of `ggshield honeytoken create-with-context`.
#[derive(Debug, Args)]
pub struct CreateWithContextArgs {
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
    /// Language to use for the context. If not set, ggshield infers the language
    /// from the repository or from OUTPUT_FILE, if set.
    #[arg(long)]
    language: Option<String>,
    /// Filename to store your honeytoken.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Runs `ggshield honeytoken create-with-context` and returns its exit code.
pub fn run(
    args: CreateWithContextArgs,
    matches: ArgMatches,
    command: CommandInfo,
) -> Result<ExitCode, Failure> {
    ExitCodePolicy::default().apply(run_command(args, matches, &command))
}

/// Creates a honeytoken in a context and writes the file of the context.
fn run_command(
    args: CreateWithContextArgs,
    matches: ArgMatches,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    let (config, services) = build_config_and_services(&Sources::load(matches)?)?;
    if let Some(path) = &args.output
        && let Ok(metadata) = metadata(path)
        && let Some(problem) = existing_file_problem(path, &metadata)
    {
        return Err(output_usage_error("create-with-context", path, problem));
    }
    let name = name_or_generated(args.name)?;
    let telemetry = Telemetry::new(command, &config);
    let client = services.api_client(&config, &telemetry).build()?;
    let infer_extensions =
        args.output.is_none() && args.language.as_deref().is_none_or(str::is_empty);
    let project_extensions = if infer_extensions {
        most_common_extensions()
    } else {
        Vec::new()
    };
    let request = CreateHoneytokenWithContext {
        name,
        honeytoken_type: args.honeytoken_type.into(),
        description: args.description,
        filename: args.output.as_deref().and_then(file_name),
        language: args.language,
        project_extensions,
    };
    let context = client.send(&request).map_err(creation_error)?;

    place_context(
        &context,
        PathBuf::from(&context.filename),
        &request.name,
        &Output::new(None),
    )?;
    Ok(ExitCode::Success)
}

/// Writes the context file and prints where it is, or the whole context if that fails.
fn place_context(
    context: &HoneytokenWithContext,
    file: PathBuf,
    name: &str,
    stdout: &Output,
) -> Result<(), Error> {
    let shown = absolute(&file);
    let message = format!(
        "Could not write the context of the honeytoken to {}.",
        file.display()
    );
    if let Err(error) = Output::new(Some(file)).text(&context.content) {
        stdout.text(&unplaced_message(context, &shown, name))?;
        return Err(error.context(message));
    }
    stdout.text(&placed_message(context, &shown, name))
}

/// Returns the message of where the honeytoken was placed and where to find it.
fn placed_message(context: &HoneytokenWithContext, file: &Path, name: &str) -> String {
    format!(
        "Honeytoken created and placed in the following context:\n\
         - file: {}\n\
         - language: {}\n\
         \n\
         {}",
        file.display(),
        context.language,
        workspace_line(context, name)
    )
}

/// Returns the context of a honeytoken whose file could not be written, with its content.
fn unplaced_message(context: &HoneytokenWithContext, file: &Path, name: &str) -> String {
    let content = context
        .content
        .strip_suffix('\n')
        .unwrap_or(&context.content);
    format!(
        "Honeytoken created in the following context:\n\
         - file: {}\n\
         - language: {}\n\
         -------------------------------\n\
         {content}\n\
         -------------------------------\n\
         {}",
        file.display(),
        context.language,
        workspace_line(context, name)
    )
}

/// Returns the line that tells where to find the honeytoken.
fn workspace_line(context: &HoneytokenWithContext, name: &str) -> String {
    format!(
        "Your honeytoken \"{name}\" is accessible in your workspace: {}",
        context.gitguardian_url
    )
}

/// Returns the last component of `path`, `..` included, as Python's `PurePath.name`.
fn file_name(path: &Path) -> Option<String> {
    match path.components().next_back()? {
        Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
        Component::ParentDir => Some("..".to_owned()),
        _ => None,
    }
}

/// Returns `file` joined to the current folder, without `.` and with `..` components.
fn absolute(file: &Path) -> PathBuf {
    let joined = match current_dir() {
        Ok(folder) => folder.join(file),
        Err(_) => file.to_path_buf(),
    };
    joined
        .components()
        .filter(|component| *component != Component::CurDir)
        .collect()
}

/// Returns the three most common extensions in the current folder, three levels deep.
fn most_common_extensions() -> Vec<String> {
    most_common(extensions_in(Path::new("."), 0))
}

/// Returns the three most common of `extensions`, ties in the order found.
fn most_common(extensions: Vec<String>) -> Vec<String> {
    let mut counts: IndexMap<String, usize> = IndexMap::new();
    for extension in extensions {
        *counts.entry(extension).or_default() += 1;
    }
    counts.sort_by(|_, first, _, second| second.cmp(first));
    counts.into_keys().take(EXTENSIONS_SENT).collect()
}

/// Returns the extensions of the files under `folder`, `depth` levels below the start, down to
/// `EXTENSIONS_DEPTH` levels.
fn extensions_in(folder: &Path, depth: usize) -> Vec<String> {
    let Ok(entries) = read_dir(folder) else {
        return Vec::new();
    };
    let mut extensions = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = metadata(&path) else {
            continue;
        };
        if metadata.is_file() {
            if let Some(extension) = extension(&path) {
                extensions.push(extension);
            }
        } else if metadata.is_dir() && depth < EXTENSIONS_DEPTH {
            extensions.extend(extensions_in(&path, depth + 1));
        }
    }
    extensions
}

/// Returns the extension of `path` from the last dot, after the dots that start it.
fn extension(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    let name = name.trim_start_matches('.');
    name.rfind('.').map(|dot| name[dot..].to_owned())
}

#[cfg(test)]
mod tests {
    use std::fs::{create_dir_all, read_to_string, write};

    use serde_json::from_str;
    use tempfile::tempdir;

    use super::*;
    use crate::utils::test_utils::exclusive;

    const CONTEXT: &str = r#"{
        "content": "AWS_SECRET_ACCESS_KEY = \"test-secret-key\"\n",
        "filename": "aws_config.py",
        "language": "python",
        "suggested_commit_message": "Add AWS configuration",
        "honeytoken_id": "d45a123f-b15d-4fea-abf6-ff2a8479de5b",
        "gitguardian_url": "https://dashboard.example.com/honeytokens/1"
    }"#;

    /// GIVEN a context file that cannot be written after the honeytoken is created
    /// WHEN the context is placed
    /// THEN the context is printed before the error, so that it is not lost, and
    /// the success message is not.
    #[test]
    fn a_failed_write_prints_the_context() {
        let folder = tempdir().expect("tempdir");
        let printed = folder.path().join("stdout.txt");
        let context: HoneytokenWithContext = from_str(CONTEXT).expect("context");

        let result = place_context(
            &context,
            folder.path().join("missing").join("aws_config.py"),
            "test-honeytoken",
            &Output::new(Some(printed.clone())),
        );

        assert!(result.is_err(), "{result:?}");
        let printed = read_to_string(printed).expect("printed text");
        assert!(
            printed.contains("AWS_SECRET_ACCESS_KEY = \"test-secret-key\""),
            "{printed}"
        );
        assert!(
            printed.contains("https://dashboard.example.com/honeytokens/1"),
            "{printed}"
        );
        assert!(
            !printed.contains("placed in the following context"),
            "{printed}"
        );
    }

    /// GIVEN extensions where two are as common as each other
    /// WHEN the most common are taken
    /// THEN the three most common come first, and the tie keeps the order found.
    #[test]
    fn most_common_keeps_the_order_of_ties() {
        let extensions = [".md", ".py", ".rs", ".py", ".rs", ".txt", ".rs"]
            .map(String::from)
            .to_vec();

        assert_eq!(most_common(extensions), [".rs", ".py", ".md"]);
    }

    /// GIVEN files at several depths, and names without an extension
    /// WHEN the extensions of the folder are listed
    /// THEN only the files of the folder and three levels of subfolders count.
    #[test]
    fn extensions_stop_three_levels_down() {
        let folder = tempdir().expect("tempdir");
        let root = folder.path();
        create_dir_all(root.join("a/b/c/d")).expect("folders");
        for file in [
            "top.py",
            ".hidden",
            "Makefile",
            "a/one.rs",
            "a/b/c/three.md",
            "a/b/c/d/four.go",
        ] {
            write(root.join(file), "").expect("file");
        }

        let mut extensions = extensions_in(root, 0);
        extensions.sort();

        assert_eq!(extensions, [".md", ".py", ".rs"]);
    }

    /// GIVEN a relative file name with `.` and `..` components
    /// WHEN it is shown as an absolute path
    /// THEN it starts at the current folder, without the `.` components, and keeps
    /// the `..` components.
    #[test]
    fn absolute_keeps_parent_components() {
        let _guard = exclusive();
        let current = current_dir().expect("current folder");

        let shown = absolute(Path::new("./sub/../escaped.py"));

        assert_eq!(shown, current.join("sub").join("..").join("escaped.py"));
    }

    /// GIVEN file names with dots at the start, in the middle and at the end
    /// WHEN their extensions are read
    /// THEN the dots that start a name are left out, and the extension runs from
    /// the last dot of the rest.
    #[test]
    fn extension_reads_names_as_python() {
        let extensions = [
            "top.py",
            "archive.tar.gz",
            ".env",
            "..env",
            ".config.yml",
            "notes.",
            "Makefile",
        ]
        .map(|name| extension(Path::new(name)));

        assert_eq!(
            extensions,
            [
                Some(".py".to_owned()),
                Some(".gz".to_owned()),
                None,
                None,
                Some(".yml".to_owned()),
                Some(".".to_owned()),
                None,
            ]
        );
    }

    /// GIVEN `--output` paths that end in a name, in `..` or in `.`
    /// WHEN the file name sent to the API is taken
    /// THEN it is the last component, `..` included, as Python's `PurePath.name`.
    #[test]
    fn file_name_keeps_parent_components() {
        let names =
            ["config/aws.py", "aws.py/.", "missing/.."].map(|path| file_name(Path::new(path)));

        assert_eq!(
            names,
            [
                Some("aws.py".to_owned()),
                Some("aws.py".to_owned()),
                Some("..".to_owned())
            ]
        );
    }
}
