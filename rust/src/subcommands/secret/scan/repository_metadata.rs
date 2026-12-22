//! The request headers of a scan of files or commits.

use std::path::Path;

use serde::Serialize;

use crate::config::{Setting, Sources};
use crate::error::Error;
use crate::git::{Git, GitError, Repository, simplify_remote_url};

/// What a scan reports with its requests: the scan mode and where the content comes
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
    /// The CI that runs the scan, such as `GITLAB`.
    #[serde(rename = "GGShield-Ci-Mode")]
    ci_mode: Option<&'static str>,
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
            repository_url: repository_url(Some(repository), sources)?,
            machine_hostname,
            ci_mode: None,
        })
    }

    /// Returns the metadata of a scan in `mode` of the files of `directory`, with the
    /// URL of the repository that contains it as `sources` give it. Outside a
    /// repository or without git, it is the fallback URL of `sources`.
    pub fn from_directory(
        mode: &'static str,
        git: &Git,
        directory: &Path,
        sources: &Sources,
    ) -> Result<Self, Error> {
        let repository = match git.repository(directory) {
            Ok(repository) => Some(repository),
            Err(GitError::NotARepository | GitError::NotFound(_) | GitError::Io(_)) => None,
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            mode,
            repository_url: repository_url(repository.as_ref(), sources)?,
            machine_hostname: None,
            ci_mode: None,
        })
    }

    /// Returns the metadata with the CI that runs the scan, such as `GITLAB`.
    pub fn with_ci_mode(mut self, ci_mode: &'static str) -> Self {
        self.ci_mode = Some(ci_mode);
        self
    }
}

/// Returns the remote URL of `repository` without its scheme, credentials, port
/// and `.git` suffix. Without a repository or a remote, or if `git remote` fails, the
/// URL of `GITGUARDIAN_GIT_REMOTE_FALLBACK_URL`, if it is set.
///
/// `None` is a repository without a URL. The error is a git failure other than a
/// failed command, such as a timeout.
fn repository_url(
    repository: Option<&Repository<'_>>,
    sources: &Sources,
) -> Result<Option<String>, Error> {
    let remote_url = match repository.map_or(Ok(None), Repository::remote_url) {
        Ok(url) => url,
        Err(GitError::Failed { .. } | GitError::Io(_)) => None,
        Err(error) => return Err(error.into()),
    };
    if let Some(url) = remote_url {
        return Ok(Some(simplify_remote_url(&url)));
    }
    let fallback_url = sources
        .setting::<String, _>(Setting::new().variable("GITGUARDIAN_GIT_REMOTE_FALLBACK_URL"))?;
    Ok(fallback_url
        .value()
        .filter(|url| !url.is_empty())
        .map(|url| simplify_remote_url(url)))
}
