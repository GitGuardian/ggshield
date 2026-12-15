//! The cleanup of git remote URLs.
use std::sync::LazyLock;

use regex::Regex;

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

/// Returns `url` without its scheme, credentials, port and `.git` suffix, with
/// `/` in place of `:`.
pub fn simplify_remote_url(url: &str) -> String {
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
        assert_eq!(simplify_remote_url(url), expected);
    }
}
