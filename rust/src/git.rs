//! Access to git repositories through the git executable.

mod patch;
mod repository;

pub use patch::{FilePatch, PatchEntry, PatchParseError, parse_patch};
pub use repository::{Git, GitError, MAX_FILES_PER_GIT_COMMAND, Repository, Tree};
