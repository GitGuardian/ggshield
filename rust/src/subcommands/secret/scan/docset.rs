use std::io::{BufReader, Read, stdin};
use std::path::{Path, PathBuf};

use clap::Args;
use gg_fs::File;
use serde::{Deserialize, Serialize};
use serde_json::Deserializer;
use uuid::Uuid;

use crate::config::{Config, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::scan_pipeline::{
    ApiScanner, InputItem, Origin, ScanInput, Scannable, Scanner, output_handlers,
};
use crate::services::Services;
use crate::subcommands::secret::scan::config::SecretScanArgs;

/// The argument that stands for standard input.
const STDIN_ARGUMENT: &str = "-";

/// The name of the docset read from standard input, as the reports show it.
const STDIN_NAME: &str = "<stdin>";

#[derive(Debug, Default, Args)]
pub struct SecretScanDocsetArgs {
    #[arg(required = true)]
    files: Vec<PathBuf>,
}

/// Scans the documents of the docset files of `args` with the settings of
/// `secret_scan_args` and reports the secrets found, as the command `command_id`.
///
/// Returns [`ExitCode::ScanFoundProblems`] if a secret was found. Fails with all
/// scan failures if some content could not be scanned and no secret was found.
pub fn run(
    args: SecretScanDocsetArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command_id: Uuid,
) -> Result<ExitCode, Error> {
    let secret_scan_config = secret_scan_args.into_config(sources, config)?;
    let docset = Docset::open(&args.files)?;
    let api_client = services.api_client(
        &secret_scan_config.global,
        &secret_scan_config.required_token_scopes(),
    )?;
    let scanner = Scanner::Api(ApiScanner::new(
        api_client,
        &secret_scan_config,
        services.pipeline.cache(),
        command_id,
    ));
    let output_handlers = output_handlers(&secret_scan_config, command_id, &docset, &services.ui);
    let summary = services
        .pipeline
        .run(&scanner, &secret_scan_config, docset, output_handlers)?;
    if summary.total_secrets_count > 0 {
        Ok(ExitCode::ScanFoundProblems)
    } else {
        Ok(ExitCode::Success)
    }
}

/// The documents of docset files.
pub struct Docset {
    files: Vec<(PathBuf, Box<dyn Read>)>,
}

impl Docset {
    /// Opens the docset files at `paths`. The path `-` is standard input, and its
    /// docset is named `<stdin>`.
    pub fn open(paths: &[PathBuf]) -> Result<Self, Error> {
        let files = paths
            .iter()
            .map(|path| {
                if path == Path::new(STDIN_ARGUMENT) {
                    let file: Box<dyn Read> = Box::new(stdin());
                    return Ok((PathBuf::from(STDIN_NAME), file));
                }
                let file: Box<dyn Read> = Box::new(File::open(path)?);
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
    #[serde(rename = "GGShield-Command-Path")]
    command_path: &'static str,
}

impl ScanInput for Docset {
    type Metadata = DocsetMetadata;

    const SCAN_TYPE: &'static str = "docset";

    fn metadata(&self) -> Self::Metadata {
        DocsetMetadata {
            mode: "docset",
            command_path: "ggshield secret scan docset",
        }
    }

    fn total(&self) -> Option<usize> {
        None
    }

    fn scannables(self) -> impl Iterator<Item = Result<InputItem, Error>> {
        self.files
            .into_iter()
            .flat_map(|(path, file)| documents(path, file))
    }
}

/// Returns the documents of the docset file `file` at `path`.
fn documents(path: PathBuf, file: impl Read) -> impl Iterator<Item = Result<InputItem, Error>> {
    Deserializer::from_reader(BufReader::new(file))
        .into_iter::<DocsetLine>()
        .flat_map(move |line| match line {
            Ok(line) => line
                .documents
                .into_iter()
                .map(|document| {
                    let origin = Origin::Document {
                        docset: path.clone(),
                        id: document.id,
                    };
                    Ok(InputItem::Scannable(Scannable::text(
                        origin,
                        document.content,
                    )))
                })
                .collect(),
            Err(source) => vec![Err(Cause::InvalidJson {
                path: path.clone(),
                source,
            }
            .into())],
        })
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;

    /// GIVEN a docset file
    /// WHEN its documents are read
    /// THEN each document of each line is a scannable, and invalid JSON is an error
    /// with the path of the file that ends the reading.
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
            &[Ok(("a", "x")), Err(())]
        },
    )]
    fn each_document_is_a_scannable(content: &str, expected: &[Result<(&str, &str), ()>]) {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("docset.jsonl");
        write(&path, content).expect("write");
        let file = File::open(&path).expect("open");

        let items: Vec<Result<(String, String), ()>> = documents(path.clone(), file)
            .map(|item| match item {
                Ok(InputItem::Scannable(scannable)) => {
                    let document = scannable.read(usize::MAX).ok().expect("content");
                    match document.origin {
                        Origin::Document { id, .. } => Ok((id, document.content)),
                        Origin::File { .. } => panic!("a document of a docset"),
                    }
                }
                Ok(InputItem::Skipped(_)) => panic!("a scannable"),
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
}
