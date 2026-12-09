//! The repository URL that the scans of a git repository send in their request
//! headers.
use std::sync::LazyLock;

use regex::Regex;

use crate::config::{Setting, Sources};
use crate::error::Error;
use crate::git::{GitError, Repository};

/// The parts of a remote URL that the repository URL leaves out, and what replaces
/// them, in the order they apply.
static REMOTE_URL_SIMPLIFICATIONS: LazyLock<[(Regex, &str); 6]> = LazyLock::new(|| {
    [
        (r"https?://", ""),
        (r".+@", ""),
        (r":\d*/", "/"),
        (r"\.git$", ""),
        (r"/_git/", "/"),
        (":", "/"),
    ]
    .map(|(pattern, replacement)| {
        (
            Regex::new(pattern).expect("valid remote URL pattern"),
            replacement,
        )
    })
});

/// Returns the remote URL of `repository` without its scheme, credentials, port
/// and `.git` suffix. Without a remote, or if `git remote` fails, the URL of
/// `GITGUARDIAN_GIT_REMOTE_FALLBACK_URL`, if it is set.
///
/// `None` is a repository without a URL. The error is a git failure other than a
/// failed command, such as a timeout.
pub fn repository_url(repository: &Repository, sources: &Sources) -> Result<Option<String>, Error> {
    let remote_url = match repository.remote_url() {
        Ok(url) => url,
        Err(GitError::Failed { .. } | GitError::Io(_)) => None,
        Err(error) => return Err(error.into()),
    };
    if let Some(url) = remote_url {
        return Ok(Some(simplify_git_url(&url)));
    }
    let fallback_url = sources
        .setting::<String, _>(Setting::new().variable("GITGUARDIAN_GIT_REMOTE_FALLBACK_URL"))?;
    Ok(fallback_url
        .value()
        .filter(|url| !url.is_empty())
        .map(|url| simplify_git_url(url)))
}

/// Returns `url` without its scheme, credentials, port and `.git` suffix, with
/// `/` in place of `:`.
fn simplify_git_url(url: &str) -> String {
    REMOTE_URL_SIMPLIFICATIONS
        .iter()
        .fold(url.to_string(), |url, (pattern, replacement)| {
            pattern.replace_all(&url, *replacement).into_owned()
        })
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN a remote URL
    /// WHEN it is simplified
    /// THEN its scheme, credentials, port and `.git` suffix are left out.
    #[parameterized(
        https = { "https://user:pass@gitlab.example.com:84/group/repo.git", "gitlab.example.com/group/repo" },
        ssh = { "git@github.com:example-org/example-repo.git", "github.com/example-org/example-repo" },
        azure = { "https://dev.azure.com/org/project/_git/repo", "dev.azure.com/org/project/repo" },
    )]
    fn simplify_git_url_keeps_host_and_path(url: &str, expected: &str) {
        assert_eq!(simplify_git_url(url), expected);
    }
}
