//! `ggshield secret scan path`: scans files and directories.

use std::env::{current_dir, home_dir};
use std::fmt::Display;
use std::fs::metadata;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use clap::Args;
use gg_fs::locations::project_root;
use gg_fs::paths::canonicalize;
use gg_fs::{ReadOptions, read_with};

use crate::cli::{CommandInfo, usage_error};
use crate::config::{Config, Sources};
use crate::error::{Cause, Error};
use crate::git::GitError;
use crate::scan_pipeline::{
    ApiScanner, Exclusions, Files, InputItem, ListFilesMode, Pipeline, ScanInput, Scanner, Summary,
    decode, output_handlers,
};
use crate::services::Services;
use crate::subcommands::git;
use crate::subcommands::secret::scan::config::SecretScanArgs;
use crate::subcommands::secret::scan::repository_metadata::RepositoryMetadata;
use crate::subcommands::secret::scan::wildcards::expand_wildcards;
use crate::telemetry::{ScanOptions, Telemetry};
use crate::utils::expand_tilde;

/// What an argument that names a file with a list of paths starts with.
const PATH_LIST_PREFIX: char = '@';

/// The characters that end a line of a list of paths, as in Python's `splitlines`.
const LINE_ENDS: [char; 10] = [
    '\n', '\r', '\x0B', '\x0C', '\x1C', '\x1D', '\x1E', '\u{85}', '\u{2028}', '\u{2029}',
];

/// Scan files and directories.
#[derive(Debug, Default, Args)]
pub struct SecretScanPathArgs {
    /// The files and directories to scan. `@file` stands for the paths that `file`
    /// lists, one per line.
    #[arg(required = true, value_name = "PATHS")]
    paths: Vec<PathBuf>,
    /// Scan directory recursively.
    #[arg(short, long)]
    recursive: bool,
    /// Confirm recursive scan.
    #[arg(short, long)]
    yes: bool,
    /// Honor content of .gitignore files. Requires git.
    #[arg(long)]
    use_gitignore: bool,
}

/// Scans the files and directories of `args` with the settings of
/// `secret_scan_args` and reports the secrets found, as the run `command`. Asks for
/// a confirmation before it scans several files, unless `--yes` is set. Results are
/// not cached.
///
/// Returns the summary of the scan, empty if the person does not confirm.
pub fn run(
    args: SecretScanPathArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
) -> Result<Summary, Error> {
    let git = git(sources)?;
    let paths = expand_paths(&args.paths)?;
    let secret_scan_config = secret_scan_args.into_config(sources, config)?;
    let exclusions = Exclusions::new(secret_scan_config.ignored_paths.iter().map(String::as_str))?;
    services.require_token(&secret_scan_config.global)?;

    let current_directory = current_dir().map_err(GitError::CurrentDirectory)?;
    let root = canonicalize(
        project_root(&current_directory)
            .as_deref()
            .unwrap_or(&current_directory),
    )?;
    if let Some(path) = paths
        .iter()
        .find(|path| exclusions.is_path_excluded(path, &root))
    {
        return Err(path_usage_error(format_args!(
            "An ignored file or directory cannot be scanned: {}",
            path.display()
        )));
    }
    if !args.recursive
        && let Some(directory) = paths.iter().find(|path| path.is_dir())
    {
        return Err(path_usage_error(format_args!(
            "{} is a directory. Use --recursive to scan directories.",
            directory.display()
        )));
    }
    let mode = if args.use_gitignore {
        ListFilesMode::AllButGitignored(&git)
    } else {
        ListFilesMode::All
    };
    let files = Files::from_paths(&paths, &exclusions, &root, &mode)?;
    files.print(&services.ui);
    if !args.yes && files.paths.len() > 1 {
        let question = format!(
            "{} files will be scanned. Do you want to continue?",
            files.paths.len()
        );
        // As in Python, a refusal is not a failure.
        if !services.ui.confirm(&question).map_err(Cause::Input)? {
            return Ok(Summary::default());
        }
    }

    let input = PathScan {
        metadata: RepositoryMetadata::from_directory(
            "path",
            &git,
            target_directory(&paths, &current_directory),
            sources,
        )?,
        files,
        paths,
    };
    let telemetry = Telemetry::new(&command, &secret_scan_config.global)
        .with_scan_options(ScanOptions::from(&secret_scan_config));
    let required_scopes = secret_scan_config.required_token_scopes();
    let api_client = services
        .api_client(&secret_scan_config.global, &telemetry)
        .scopes(&required_scopes)
        .check()?;
    let scanner = Scanner::Api(ApiScanner::new(api_client, &secret_scan_config));
    // A folder can hold files that cannot be read, but a scan of named files that
    // reads none of them must not pass.
    if input.paths.iter().all(|path| path.is_file()) {
        input.files.check_any_readable()?;
    }
    let output_handlers = output_handlers(&secret_scan_config, command.id, &input, &services.ui);
    Pipeline::new(None).run(&scanner, input, output_handlers)
}

/// The files of a path scan.
struct PathScan {
    /// The canonical paths to scan, which form the id of the scan in the JSON report.
    paths: Vec<PathBuf>,
    files: Files,
    metadata: RepositoryMetadata,
}

impl ScanInput for PathScan {
    type Metadata = RepositoryMetadata;

    const SCAN_TYPE: &'static str = "path_scan";

    fn metadata(&self) -> Self::Metadata {
        self.metadata.clone()
    }

    fn report_id(&self) -> Option<String> {
        let paths: Vec<String> = self
            .paths
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        Some(paths.join(" "))
    }

    fn total(&self) -> Option<usize> {
        Some(self.files.paths.len())
    }

    fn scannables(self) -> impl Iterator<Item = Result<InputItem, Error>> {
        self.files
            .scannables()
            .map(|scannable| Ok(InputItem::Scannable(scannable)))
    }
}

/// Returns the directory whose repository the scan reports.
fn target_directory<'path>(paths: &'path [PathBuf], current: &'path Path) -> &'path Path {
    match paths {
        [path] if path.is_dir() => path,
        [path] => path.parent().unwrap_or(current),
        _ => current,
    }
}

/// Returns the usage error of the command with `message`.
fn path_usage_error(message: impl Display) -> Error {
    usage_error(&["secret", "scan", "path"], message)
}

/// Returns the canonical paths that `arguments` name, at least one.
fn expand_paths(arguments: &[PathBuf]) -> Result<Vec<PathBuf>, Error> {
    let mut paths = Vec::new();
    for argument in arguments {
        let list_file = argument
            .to_str()
            .and_then(|argument| argument.strip_prefix(PATH_LIST_PREFIX));
        if let Some(list_file) = list_file {
            paths.extend(listed_paths(Path::new(list_file))?);
        } else if cfg!(windows) {
            // The shells of Windows do not expand `~` and wildcards.
            let argument = match home_dir() {
                Some(home) => expand_tilde(argument, &home),
                None => argument.clone(),
            };
            for path in expand_wildcards(&argument) {
                paths.push(existing_path(&path, "")?);
            }
        } else {
            paths.push(existing_path(argument, "")?);
        }
    }
    if paths.is_empty() {
        return Err(path_usage_error(
            "No paths provided. The path lists hold no path.",
        ));
    }
    Ok(paths)
}

/// Returns the canonical paths that `list_file` lists, one per line.
fn listed_paths(list_file: &Path) -> Result<Vec<PathBuf>, Error> {
    if !list_file.is_file() {
        return Err(path_usage_error(format_args!(
            "Path list file '{}' does not exist or is not a file.",
            list_file.display()
        )));
    }
    let content = read_with(list_file, &ReadOptions::default())?;
    let Some(content) = decode(&content) else {
        return Err(path_usage_error(format_args!(
            "Path list file '{}' is not text.",
            list_file.display()
        )));
    };
    content
        .replace("\r\n", "\n")
        .split(LINE_ENDS)
        .map(str::trim)
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(index, line)| {
            let place = format!("In '{}', line {}: ", list_file.display(), index + 1);
            existing_path(Path::new(line), &place)
        })
        .collect()
}

/// Returns the canonical form of `path`. If it does not exist, it is a usage error
/// that starts with `place`, which says where the path was read, or is empty.
fn existing_path(path: &Path, place: &str) -> Result<PathBuf, Error> {
    canonicalize(path).map_err(|error| {
        let is_missing = matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory);
        if is_missing || is_link_loop(path) {
            return path_usage_error(format_args!(
                "{place}Path '{}' does not exist.",
                path.display()
            ));
        }
        let error = Error::from(error);
        if place.is_empty() {
            error
        } else {
            error.context(place)
        }
    })
}

/// Whether `path` cannot be resolved because its symbolic links form a loop.
fn is_link_loop(path: &Path) -> bool {
    #[cfg(unix)]
    const LINK_LOOP: i32 = libc::ELOOP;
    // ERROR_CANT_RESOLVE_FILENAME
    #[cfg(windows)]
    const LINK_LOOP: i32 = 1921;
    metadata(path).is_err_and(|error| error.raw_os_error() == Some(LINK_LOOP))
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use tempfile::tempdir;

    use super::*;

    /// GIVEN a symbolic link that points to itself
    /// WHEN it is resolved
    /// THEN the error says that the path does not exist.
    #[cfg(unix)]
    #[test]
    fn a_link_loop_does_not_exist() {
        let directory = tempdir().expect("tempdir");
        let link = directory.path().join("loop");
        std::os::unix::fs::symlink(&link, &link).expect("create the link");

        let error = existing_path(&link, "").expect_err("a loop").to_string();

        assert!(error.contains("does not exist"), "{error}");
    }

    /// GIVEN a list of paths with a blank line and a path that does not exist
    /// WHEN it is read
    /// THEN the error names the line of the missing path, blank lines counted.
    #[test]
    fn a_missing_path_of_a_list_is_named_with_its_line() {
        let directory = tempdir().expect("tempdir");
        let directory = canonicalize(directory.path()).expect("canonical path");
        let file = directory.join("a.txt");
        let list = directory.join("paths.txt");
        write(&file, "a").expect("write");
        write(&list, format!("{}\n\nmissing.txt\n", file.display())).expect("write");
        let error = listed_paths(&list).expect_err("a missing path").to_string();

        assert!(error.contains("line 3"), "{error}");
        assert!(error.contains("missing.txt"), "{error}");
    }
}
