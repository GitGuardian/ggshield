//! Copies of the conversation an agent keeps beside its session log, each
//! written whole rather than appended.
//!
//! Copilot CLI names a session after its first prompt: `workspace.yaml`, next
//! to `events.jsonl`, holds that prompt as `name:` from the session's start.

use std::path::{Path, PathBuf};

use crate::subcommands::secret::scan::ai_hook::payload::Agent;

/// The copies kept beside `transcript`, the agent's checked session log.
pub(super) fn whole_files(agent: Agent, transcript: &Path) -> Vec<PathBuf> {
    match agent {
        Agent::Copilot => transcript
            .parent()
            .map(|session| session.join("workspace.yaml"))
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether `text`, one of those copies after redaction, is still valid. A
/// plain YAML scalar that now starts with `*` reads as an alias and fails.
pub(super) fn still_valid(text: &str) -> bool {
    serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text).is_ok()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use yare::parameterized;

    /// GIVEN a session log
    /// WHEN its whole-file copies are listed
    /// THEN Copilot CLI's is `workspace.yaml` beside it, and other agents have none.
    #[parameterized(
        copilot = { Agent::Copilot, &["/r/s1/workspace.yaml"] },
        junie = { Agent::Junie, &[] },
        vscode = { Agent::VsCode, &[] },
    )]
    fn lists_the_copies_beside_the_log(agent: Agent, expected: &[&str]) {
        let expected: Vec<PathBuf> = expected.iter().map(PathBuf::from).collect();
        assert_eq!(
            whole_files(agent, Path::new("/r/s1/events.jsonl")),
            expected
        );
    }

    /// GIVEN `workspace.yaml` content after redaction
    /// WHEN it is checked
    /// THEN stars inside a quoted name keep it valid, and stars that start a
    /// plain name make an alias, which is refused.
    #[parameterized(
        quoted = { "id: s1\nname: 'key is ***** ok'\n", true },
        plain_inside = { "id: s1\nname: key is ***** ok\n", true },
        plain_start = { "id: s1\nname: ***** is my key\n", false },
    )]
    fn checks_the_yaml_still_parses(text: &str, expected: bool) {
        assert_eq!(still_valid(text), expected);
    }
}
