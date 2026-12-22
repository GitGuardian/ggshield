use std::io::{BufRead, BufReader, Read, stdin};
use std::path::{Path, PathBuf};

use clap::error::ErrorKind;
use clap::{ArgAction, Args, CommandFactory};
use gg_fs::File;
use serde::de::Error as _;
use serde::{Deserialize, Serialize};

use crate::cli::{CommandInfo, GGShield};
use crate::config::{Config, Sources};
use crate::error::{Cause, Error};
use crate::scan_pipeline::{
    ApiScanner, InputItem, Origin, Pipeline, ReportScan, ScanInput, Scannable, Scanner, SubScan,
    Summary, output_handlers,
};
use crate::services::Services;
use crate::subcommands::secret::scan::config::SecretScanArgs;
use crate::telemetry::{ScanOptions, Telemetry};

/// The argument that stands for standard input.
const STDIN_ARGUMENT: &str = "-";

/// The name of the docset read from standard input, as the reports show it.
const STDIN_NAME: &str = "<stdin>";

#[derive(Debug, Default, Args)]
pub struct SecretScanDocsetArgs {
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Scans the documents of the docset files of `args` with the settings of
/// `secret_scan_args` and reports the secrets found, as the run `command`.
/// Results are not cached.
///
/// Returns the summary of the scan. Fails with all scan failures if some content
/// could not be scanned and no secret was found.
pub fn run(
    args: SecretScanDocsetArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
) -> Result<Summary, Error> {
    let secret_scan_config = secret_scan_args.into_config(sources, config)?;
    let docset = Docset::open(&args.files)?;
    let telemetry = Telemetry::new(&command, &secret_scan_config.global)
        .with_scan_options(ScanOptions::from(&secret_scan_config));
    let required_scopes = secret_scan_config.required_token_scopes();
    let api_client = services
        .api_client(&secret_scan_config.global, &telemetry)
        .scopes(&required_scopes)
        .check()?;
    let scanner = Scanner::Api(ApiScanner::new(api_client, &secret_scan_config));
    let output_handlers = output_handlers(&secret_scan_config, command.id, &docset, &services.ui);
    Pipeline::new(None).run(&scanner, docset, output_handlers)
}

/// The documents of docset files.
pub struct Docset {
    files: Vec<(PathBuf, Box<dyn Read>)>,
}

impl Docset {
    /// Opens the docset files at `paths`. The path `-` is standard input, and its
    /// docset is named `<stdin>`. A path that is a directory or cannot be opened
    /// is a usage error.
    pub fn open(paths: &[PathBuf]) -> Result<Self, Error> {
        let files = paths
            .iter()
            .map(|path| {
                if path == Path::new(STDIN_ARGUMENT) {
                    let file: Box<dyn Read> = Box::new(stdin());
                    return Ok((PathBuf::from(STDIN_NAME), file));
                }
                if path.is_dir() {
                    let message = format!("the docset file '{}' is a directory", path.display());
                    return Err(GGShield::command()
                        .error(ErrorKind::ValueValidation, message)
                        .into());
                }
                let file: Box<dyn Read> = Box::new(File::open(path).map_err(|error| {
                    let cause = error.cause();
                    let message = format!(
                        "the docset file '{}' cannot be opened: {cause}",
                        path.display()
                    );
                    GGShield::command().error(ErrorKind::ValueValidation, message)
                })?);
                Ok((path.clone(), file))
            })
            .collect::<Result<_, Error>>()?;
        Ok(Self { files })
    }
}

/// One line of a docset file.
#[derive(Deserialize)]
struct DocsetLine {
    documents: Vec<DocsetDocument>,
}

/// A document of a docset file.
#[derive(Deserialize)]
struct DocsetDocument {
    id: String,
    content: String,
}

/// What a scan reports about a docset.
#[derive(Serialize)]
pub struct DocsetMetadata {
    #[serde(rename = "mode")]
    mode: &'static str,
}

impl ScanInput for Docset {
    type Metadata = DocsetMetadata;

    const SCAN_TYPE: &'static str = "docset";

    fn metadata(&self) -> Self::Metadata {
        DocsetMetadata { mode: "docset" }
    }

    fn total(&self) -> Option<usize> {
        Some(self.files.len())
    }

    fn scannables(self) -> impl Iterator<Item = Result<InputItem, Error>> {
        self.files
            .into_iter()
            .flat_map(|(path, file)| documents(path, file))
    }
}

/// Returns the sub-scan of the docset file `file` at `path`, then its documents.
/// An empty file returns nothing, so that it is not listed. Each line of the file
/// is one JSON value, so a blank line is an error.
fn documents(path: PathBuf, file: impl Read) -> impl Iterator<Item = Result<InputItem, Error>> {
    let sub_scan = SubScan {
        id: path.display().to_string(),
        author: None,
    };
    let documents = BufReader::new(file)
        .split(b'\n')
        .enumerate()
        .flat_map(move |(index, line)| {
            let line = line
                .map_err(serde_json::Error::custom)
                .and_then(|line| serde_json::from_slice::<DocsetLine>(&line));
            match line {
                Ok(line) => line
                    .documents
                    .into_iter()
                    .map(|document| {
                        let origin = Origin {
                            path: Some(report_path(&document.id)),
                            name: document.id,
                            on_disk: false,
                            scan: ReportScan::SubScan(path.display().to_string()),
                            mode: None,
                        };
                        Ok(InputItem::Scannable(Scannable::text(
                            origin,
                            document.content,
                        )))
                    })
                    .collect(),
                Err(source) => {
                    let cause = Cause::InvalidJson {
                        path: path.clone(),
                        source,
                    };
                    let line_number = index + 1;
                    vec![Err(
                        Error::from(cause).context(format!("The error is in line {line_number}."))
                    )]
                }
            }
        });
    let mut documents = documents.peekable();
    let announcement = if documents.peek().is_some() {
        Some(Ok(InputItem::SubScan(sub_scan)))
    } else {
        None
    };
    announcement.into_iter().chain(documents)
}

/// Returns the path of the document id `id` read as a URL, without its query and
/// fragment. The JSON report shows it as the file name of the document, as the
/// Python ggshield does. An id without a path gives `.`.
fn report_path(id: &str) -> String {
    let id = id.split(['#', '?']).next().unwrap_or(id);
    let rest = match id.split_once(':') {
        Some((scheme, rest))
            if scheme.starts_with(|first: char| first.is_ascii_alphabetic())
                && scheme.chars().all(|character| {
                    character.is_ascii_alphanumeric() || "+-.".contains(character)
                }) =>
        {
            rest
        }
        _ => id,
    };
    let path = match rest.strip_prefix("//") {
        Some(authority) => authority.find('/').map_or("", |start| &authority[start..]),
        None => rest,
    };
    let last_segment = path.rfind('/').unwrap_or(0);
    let path = match path[last_segment..].find(';') {
        Some(parameters) => &path[..last_segment + parameters],
        None => path,
    };
    let segments: Vec<&str> = path
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect();
    match (path.starts_with('/'), segments.is_empty()) {
        (true, _) => format!("/{}", segments.join("/")),
        (false, true) => ".".to_string(),
        (false, false) => segments.join("/"),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;

    /// GIVEN a docset file
    /// WHEN its documents are read
    /// THEN each document of each line is a scannable, and a line that is blank or
    /// not valid JSON is an error with the path of the file.
    #[parameterized(
        documents_of_one_line = {
            r#"{"documents": [{"id": "a", "content": "x"}, {"id": "b", "content": "y"}]}"#,
            &[Ok(("a", "x")), Ok(("b", "y"))]
        },
        documents_of_several_lines = {
            "{\"documents\": [{\"id\": \"a\", \"content\": \"x\"}]}\n\
             {\"documents\": [{\"id\": \"b\", \"content\": \"y\"}]}\n",
            &[Ok(("a", "x")), Ok(("b", "y"))]
        },
        empty_file = { "", &[] },
        invalid_json = {
            "{\"documents\": [{\"id\": \"a\", \"content\": \"x\"}]}\n\
             not json\n\
             {\"documents\": [{\"id\": \"b\", \"content\": \"y\"}]}\n",
            &[Ok(("a", "x")), Err(()), Ok(("b", "y"))]
        },
        blank_line = {
            "{\"documents\": [{\"id\": \"a\", \"content\": \"x\"}]}\n\
             \n\
             {\"documents\": [{\"id\": \"b\", \"content\": \"y\"}]}\n",
            &[Ok(("a", "x")), Err(()), Ok(("b", "y"))]
        },
    )]
    fn each_document_is_a_scannable(content: &str, expected: &[Result<(&str, &str), ()>]) {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("docset.jsonl");
        write(&path, content).expect("write");
        let file = File::open(&path).expect("open");

        let items: Vec<Result<(String, String), ()>> = documents(path.clone(), file)
            .skip(1)
            .map(|item| match item {
                Ok(InputItem::Scannable(scannable)) => {
                    let document = scannable.read(usize::MAX).ok().expect("content");
                    Ok((document.origin.name, document.content))
                }
                Ok(InputItem::Skipped(_) | InputItem::SubScan(_)) => panic!("a scannable"),
                Err(error) => match error.cause() {
                    Cause::InvalidJson { path: found, .. } if *found == path => Err(()),
                    _ => panic!("invalid JSON in {}, got {error}", path.display()),
                },
            })
            .collect();

        let expected: Vec<Result<(String, String), ()>> = expected
            .iter()
            .map(|item| item.map(|(id, content)| (id.to_string(), content.to_string())))
            .collect();
        assert_eq!(items, expected);
    }

    /// GIVEN a document id
    /// WHEN its path for the JSON report is read
    /// THEN it is the path of the id as a URL, or the id if it is no URL.
    #[parameterized(
        url_with_fragment = { "https://example.com/org/repo/issues/1#comment-2", "/org/repo/issues/1" },
        url_with_query = { "https://example.com/a//b/?page=2", "/a/b" },
        url_with_parameters = { "https://example.com/a/b;version=1", "/a/b" },
        url_without_path = { "https://example.com", "." },
        scheme_without_host = { "issue:42", "42" },
        no_url = { "doc-1", "doc-1" },
        relative_path = { "notes/./café.md", "notes/café.md" },
    )]
    fn report_path_is_the_url_path_of_the_id(id: &str, expected: &str) {
        assert_eq!(report_path(id), expected);
    }

    /// GIVEN a path that does not exist or is a directory
    /// WHEN the docset files are opened
    /// THEN the command fails with a usage error.
    #[parameterized(
        missing_file = { "missing.jsonl" },
        directory = { "" },
    )]
    fn an_unreadable_path_is_a_usage_error(name: &str) {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(name);

        let result = Docset::open(&[path]);

        let error = result.err().expect("an error");
        assert!(matches!(error.cause(), Cause::Usage(_)));
    }
}
