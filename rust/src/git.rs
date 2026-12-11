//! Access to git repositories through the git executable.

mod commit;
mod patch;
mod repository;

pub use commit::{Author, CommitInformation, FileMode, PatchFileInfo, parse_commit_information};
pub use patch::{FilePatch, PatchEntry, PatchParseError, parse_patch};
pub use repository::{Git, GitError, GitOptions, MAX_FILES_PER_GIT_COMMAND, Repository, Tree};
