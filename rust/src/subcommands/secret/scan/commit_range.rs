//! What the scans of git content share.

use gg_fs::has_binary_extension;
use serde::Serialize;

use crate::config::Sources;
use crate::error::Error;
use crate::git::{FilePatch, GitError, PatchEntry, Repository, parse_patch};
use crate::scan_pipeline::{
    Exclusions, InputItem, Origin, ReportScan, Scannable, SkipReason, Skipped,
};
use crate::subcommands::secret::scan::repository_url::repository_url;

/// Returns the input items of a patch of `revision` that git printed: one
/// scannable per file with changes as text, and a skipped item per binary file.
/// Files that match `exclusions` have none. The items belong to `scan` and are
/// named `commit://<revision>/<path>`. The pre-commit input uses it with the
/// revision `staged`.
pub fn patch_items(
    output: &str,
    revision: &str,
    exclusions: &Exclusions,
    scan: &ReportScan,
) -> Result<Vec<InputItem>, Error> {
    let entries = parse_patch(output, |path| exclusions.is_excluded(path)).map_err(|source| {
        GitError::InvalidPatch {
            revision: revision.to_string(),
            source,
        }
    })?;
    let origin = |path: &str| Origin {
        name: format!("commit://{revision}/{path}"),
        path: Some(path.to_string()),
        scan: scan.clone(),
    };
    let items = entries.into_iter().map(|entry| match entry {
        PatchEntry::File(FilePatch { path, content }) => {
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
    });
    Ok(items.collect())
}

/// What a scan of git content reports: the scan mode and where the content comes
/// from.
#[derive(Clone, Serialize)]
pub struct RepositoryMetadata {
    /// The scan mode, such as `pre_commit`.
    #[serde(rename = "mode")]
    mode: &'static str,
    #[serde(rename = "GGShield-Repository-URL")]
    repository_url: Option<String>,
    #[serde(rename = "GGShield-Machine-Hostname")]
    machine_hostname: Option<String>,
}

impl RepositoryMetadata {
    /// Returns the metadata of a scan in `mode` of content of `repository`, with
    /// its repository URL as `sources` give it and `machine_hostname`.
    pub fn new(
        mode: &'static str,
        repository: &Repository<'_>,
        machine_hostname: Option<String>,
        sources: &Sources,
    ) -> Result<Self, Error> {
        Ok(Self {
            mode,
            repository_url: repository_url(repository, sources)?,
            machine_hostname,
        })
    }
}
