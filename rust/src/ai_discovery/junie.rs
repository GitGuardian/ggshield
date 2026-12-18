//! The projects of Junie CLI.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use gg_fs::paths::canonicalize;
use serde_json::Value;

use crate::ai_agent::Agent;
use crate::ai_discovery::configuration::load_jsonl_file;

/// The projects that Junie opened a session for, from the `projectDir` of each
/// line of `~/.junie/sessions/index.jsonl`, that exist, resolved. A line that
/// is not JSON is skipped.
pub fn project_directories(home: &Path) -> Vec<PathBuf> {
    let index = Agent::Junie
        .config_folder(home)
        .join("sessions")
        .join("index.jsonl");
    let mut seen = HashSet::new();
    let mut directories = Vec::new();
    for summary in load_jsonl_file(&index) {
        let Some(directory) = summary.get("projectDir").and_then(Value::as_str) else {
            continue;
        };
        if !seen.insert(directory.to_owned()) {
            continue;
        }
        let path = PathBuf::from(directory);
        if path.is_dir()
            && let Ok(path) = canonicalize(&path)
        {
            directories.push(path);
        }
    }
    directories
}
