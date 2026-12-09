//! `ggshield secret scan pre-commit`: scans the changes staged in a git repository,
//! as a pre-commit hook.
use std::mem::take;

use clap::Args;
use serde::Serialize;

use crate::cli::CommandInfo;
use crate::config::{Config, Setting, Sources};
use crate::error::Error;
use crate::git::{
    FilePatch, GitError, MAX_FILES_PER_GIT_COMMAND, PatchEntry, Repository, Tree, parse_patch,
};
use crate::scan_pipeline::{
    ApiScanner, Exclusions, InputItem, Origin, OutputFormat, Pipeline, ReportScan, ScanInput,
    Scannable, Scanner, SkipReason, Skipped, Summary, has_binary_extension, output_handlers,
};
use crate::services::Services;
use crate::subcommands;
use crate::subcommands::secret::scan::config::{FailOnServerErrorArgs, SecretScanArgs};
use crate::subcommands::secret::scan::repository_url::repository_url;
use crate::telemetry::{ScanOptions, Telemetry, machine_hostname};

/// The hooks of the pre-commit framework that the `SKIP` variable can name to skip
/// ggshield.
const SKIPPED_HOOK_NAMES: [&str; 2] = ["ggshield", "ggshield-push"];

/// The reference of the commit being merged while a merge with conflicts is in
/// progress.
const MERGE_HEAD: &str = "MERGE_HEAD";

/// What the documents of the staged changes are named after, in place of a commit
/// SHA.
const STAGED: &str = "staged";

/// Scan as a pre-commit hook all changes that have been staged in a git repository.
#[derive(Debug, Default, Args)]
pub struct SecretScanPreCommitArgs {
    /// When scanning a merge commit, scan all files, including those that merged
    /// without conflicts.
    #[arg(long)]
    scan_all_merge_files: bool,
    #[command(flatten)]
    pub fail_on_server_error: FailOnServerErrorArgs,
    /// The arguments that the pre-commit framework passes. They are ignored.
    #[arg(hide = true)]
    precommit_args: Vec<String>,
}

/// Scans the changes staged in the repository of the current directory with the
/// settings of `secret_scan_args`, and reports the secrets found as text on
/// standard output. `command` identifies the command in the request headers and
/// the reports. The output format and destination options are ignored.
/// `fail_on_server_error` is the value that the exit code policy of the command
/// uses.
///
/// During a merge, only the files that differ from both merged commits are
/// scanned, unless `--scan-all-merge-files` is set. Nothing is scanned if the
/// `SKIP` variable names the hook.
///
/// Returns the summary of the scan, empty if nothing was scanned. If a secret was
/// found, it prints how to remediate it after the report.
pub fn run(
    args: SecretScanPreCommitArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
    fail_on_server_error: bool,
) -> Result<Summary, Error> {
    // Read before `SKIP`, so that an invalid timeout fails a skipped hook too.
    let git = subcommands::git(sources)?;
    let mut secret_scan_config = secret_scan_args.into_config(sources, config)?;
    secret_scan_config.output_format = OutputFormat::Text;
    secret_scan_config.output = None;
    secret_scan_config.fail_on_server_error = fail_on_server_error;
    let exclusions = Exclusions::new(secret_scan_config.ignored_paths.iter().map(String::as_str))?;
    services.require_token(&secret_scan_config.global)?;
    if skip_requested(sources)? {
        services
            .ui
            .warning("Skipping ggshield hook based on SKIP environment variable.");
        return Ok(Summary::default());
    }

    let repository = git.current_repository()?;
    let merge_branch = merge_branch(&args, &repository, sources)?;
    let changes = StagedChanges::new(
        &repository,
        merge_branch.as_deref(),
        &exclusions,
        machine_hostname(sources)?,
        sources,
    )?;

    let telemetry = Telemetry::new(&command, &secret_scan_config.global)
        .with_scan_options(ScanOptions::from(&secret_scan_config));
    let required_scopes = secret_scan_config.required_token_scopes();
    let api_client = services
        .api_client(&secret_scan_config.global, &telemetry)
        .scopes(&required_scopes)
        .check()?;
    let remediation_messages = api_client
        .check
        .remediation_messages
        .clone()
        .unwrap_or_default();
    let scanner = Scanner::Api(ApiScanner::new(api_client, &secret_scan_config));
    let output_handlers = output_handlers(&secret_scan_config, command.id, &changes, &services.ui);
    let summary = Pipeline::new(None).run(&scanner, changes, output_handlers)?;
    if summary.total_secrets_count > 0 {
        services.ui.info(remediation_messages.pre_commit());
    }
    Ok(summary)
}

/// Whether the `SKIP` variable of the pre-commit framework names the hook. It
/// holds hook names separated by commas.
fn skip_requested(sources: &Sources) -> Result<bool, Error> {
    let skip = sources.setting::<String, _>(Setting::new().variable("SKIP"))?;
    Ok(skip.value().is_some_and(|names| {
        names
            .split(',')
            .any(|name| SKIPPED_HOOK_NAMES.contains(&name.trim().to_lowercase().as_str()))
    }))
}

/// Returns the branch being merged into the current one, if a merge is in
/// progress and `--scan-all-merge-files` is not set: `MERGE_HEAD` while the merge
/// has conflicts, or else the last word of `GIT_REFLOG_ACTION` if its first word
/// is `merge`.
///
/// `None` means that no merge is in progress or that all files are scanned. The
/// error is a git or setting failure.
fn merge_branch(
    args: &SecretScanPreCommitArgs,
    repository: &Repository<'_>,
    sources: &Sources,
) -> Result<Option<String>, Error> {
    if args.scan_all_merge_files {
        return Ok(None);
    }
    if repository.has_reference(MERGE_HEAD)? {
        return Ok(Some(MERGE_HEAD.to_string()));
    }
    let reflog_action =
        sources.setting::<String, _>(Setting::new().variable("GIT_REFLOG_ACTION"))?;
    let reflog_action = reflog_action.value().map_or("", String::as_str);
    if reflog_action.split(' ').next() != Some("merge") {
        return Ok(None);
    }
    Ok(reflog_action.split(' ').next_back().map(str::to_string))
}

/// The changes staged in a repository, read as patches when the scan asks for
/// them.
pub struct StagedChanges<'command> {
    repository: &'command Repository<'command>,
    exclusions: &'command Exclusions,
    /// During a merge, the paths to read. `None` reads all the staged changes.
    merge_paths: Option<Vec<String>>,
    /// The URL of the repository, as its remotes give it.
    repository_url: Option<String>,
    /// The hostname of the machine, if the scan requests send it.
    machine_hostname: Option<String>,
}

/// What a scan reports about the staged changes.
#[derive(Serialize)]
pub struct StagedChangesMetadata {
    #[serde(rename = "mode")]
    mode: &'static str,
    #[serde(rename = "GGShield-Repository-URL")]
    repository_url: Option<String>,
    #[serde(rename = "GGShield-Machine-Hostname")]
    machine_hostname: Option<String>,
}

impl<'command> StagedChanges<'command> {
    /// Returns the staged changes of `repository`, without the files that match
    /// `exclusions`. During the merge of `merge_branch`, only the files whose
    /// staged content differs from both merged commits are read. The scan
    /// requests send `machine_hostname`, and the repository URL of `sources`.
    fn new(
        repository: &'command Repository<'command>,
        merge_branch: Option<&str>,
        exclusions: &'command Exclusions,
        machine_hostname: Option<String>,
        sources: &Sources,
    ) -> Result<Self, Error> {
        let merge_paths = match merge_branch {
            None => None,
            Some(branch) => Some(conflicting_paths(repository, branch)?),
        };
        Ok(Self {
            repository,
            exclusions,
            merge_paths,
            repository_url: repository_url(repository, sources)?,
            machine_hostname,
        })
    }

    /// Returns the items of the patch of `paths`, or of all staged changes
    /// without paths.
    fn items(&self, paths: &[String]) -> Result<Vec<InputItem>, Error> {
        let output = self.repository.staged_patch(paths)?;
        let entries =
            parse_patch(&output, |path| self.exclusions.is_excluded(path)).map_err(|source| {
                GitError::InvalidPatch {
                    revision: STAGED.to_string(),
                    source,
                }
            })?;
        Ok(entries.into_iter().map(input_item).collect())
    }
}

/// Returns the staged paths that differ from both `HEAD` and `merge_branch`.
fn conflicting_paths(
    repository: &Repository<'_>,
    merge_branch: &str,
) -> Result<Vec<String>, Error> {
    let staged = repository.staged_paths()?;
    let in_merge_branch = repository.file_shas(Tree::Commit(merge_branch), &staged)?;
    let in_head = repository.file_shas(Tree::Commit("HEAD"), &staged)?;
    let mut in_index: Vec<(String, String)> = repository
        .file_shas(Tree::Index, &staged)?
        .into_iter()
        .collect();
    in_index.sort();
    Ok(in_index
        .into_iter()
        .filter(|(path, sha)| {
            in_head.get(path) != Some(sha) && in_merge_branch.get(path) != Some(sha)
        })
        .map(|(path, _)| path)
        .collect())
}

/// Returns the input item of a patch entry: the hunks of a file, or a skipped
/// binary file.
fn input_item(entry: PatchEntry) -> InputItem {
    let origin = |path: &str| Origin {
        name: format!("commit://{STAGED}/{path}"),
        path: Some(path.to_string()),
        scan: ReportScan::Command,
    };
    match entry {
        PatchEntry::File(FilePatch { path, content, .. }) => {
            InputItem::Scannable(Scannable::patch(origin(&path), content))
        }
        PatchEntry::Binary(path) => {
            let path = path.unwrap_or_default();
            InputItem::Skipped(Skipped {
                origin: origin(&path),
                reason: SkipReason::Binary {
                    known_format: has_binary_extension(&path),
                },
            })
        }
    }
}

impl ScanInput for StagedChanges<'_> {
    type Metadata = StagedChangesMetadata;

    const SCAN_TYPE: &'static str = "pre-commit";

    fn metadata(&self) -> Self::Metadata {
        StagedChangesMetadata {
            mode: "pre_commit",
            repository_url: self.repository_url.clone(),
            machine_hostname: self.machine_hostname.clone(),
        }
    }

    fn total(&self) -> Option<usize> {
        None
    }

    fn scannables(mut self) -> impl Iterator<Item = Result<InputItem, Error>> {
        // A batch without paths reads all the staged changes. A merge without
        // paths to scan has no batch.
        let batches: Vec<Vec<String>> = match take(&mut self.merge_paths) {
            None => vec![Vec::new()],
            Some(paths) => paths
                .chunks(MAX_FILES_PER_GIT_COMMAND)
                .map(<[String]>::to_vec)
                .collect(),
        };
        batches
            .into_iter()
            .flat_map(move |paths| match self.items(&paths) {
                Ok(items) => items.into_iter().map(Ok).collect::<Vec<_>>(),
                Err(error) => vec![Err(error)],
            })
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN a binary file of a patch
    /// WHEN it becomes an input item
    /// THEN it is skipped, as a known format only if its extension is one.
    #[parameterized(
        known_format = { "logo.png", true },
        unknown_format = { "data.dat", false },
    )]
    fn a_binary_file_is_skipped(path: &str, known_format: bool) {
        let InputItem::Skipped(skipped) = input_item(PatchEntry::Binary(Some(path.to_string())))
        else {
            panic!("a binary file is skipped");
        };

        assert_eq!(skipped.origin.name, format!("commit://staged/{path}"));
        assert_eq!(skipped.reason, SkipReason::Binary { known_format });
    }
}
