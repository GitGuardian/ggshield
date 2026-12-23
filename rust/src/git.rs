//! Access to git repositories through the git executable.

mod commit;
mod patch;
mod remote_url;
mod repository;
mod user_config;

pub use commit::{Author, CommitInformation, FileMode, PatchFileInfo, parse_commit_information};
pub use patch::{FilePatch, PatchEntry, PatchParseError, parse_patch};
pub use remote_url::{hide_url_credentials, simplify_remote_url};
pub use repository::{Git, GitError, GitOptions, MAX_FILES_PER_GIT_COMMAND, Repository, Tree};
pub use user_config::UserConfig;
