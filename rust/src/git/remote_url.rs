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

/// The user name and the password of a URL, with the `://` before them.
static URL_CREDENTIALS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"://[^/\s]*@").expect("valid URL credentials pattern"));

/// Returns `text` with `***` in place of the user name and the password of each URL
/// in it.
pub fn hide_url_credentials(text: &str) -> String {
    URL_CREDENTIALS.replace_all(text, "://***@").into_owned()
}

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

    /// GIVEN a text with a URL
    /// WHEN its credentials are hidden
    /// THEN the user name and the password are replaced, and the rest is unchanged.
    #[parameterized(
        password = { "clone 'https://user:pass@host:84/r.git'", "clone 'https://***@host:84/r.git'" },
        token_only = { "https://token@host/r.git", "https://***@host/r.git" },
        at_sign_in_password = { "https://user:p@ss@host/r.git", "https://***@host/r.git" },
        at_sign_in_path = { "https://host/@scope/r.git", "https://host/@scope/r.git" },
        two_urls = { "https://a@host/ https://b@host/", "https://***@host/ https://***@host/" },
    )]
    fn url_credentials_are_hidden(text: &str, expected: &str) {
        assert_eq!(hide_url_credentials(text), expected);
    }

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
