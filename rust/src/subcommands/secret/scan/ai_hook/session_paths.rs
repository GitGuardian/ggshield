//! Where the session file of an event is, for the agents whose payload does not
//! name a file inside their own session folder.
//!
//! Copilot CLI and Junie send only a `session_id`. Each keeps one append-only
//! JSON lines log per session, `<session folder>/<session_id>/events.jsonl`.
//! VS Code (Copilot Chat) names its transcript,
//! `<workspace storage>/GitHub.copilot-chat/transcripts/<session_id>.jsonl`,
//! under a user data folder that differs by build and platform, so that
//! `transcripts` folder is the only one the helper writes in. Kiro sends only a
//! `session_id`, which `kiro_session` finds among its buckets.

use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::subcommands::secret::scan::ai_hook::kiro_session;
use crate::subcommands::secret::scan::ai_hook::payload::Agent;

/// The session log of Copilot CLI and Junie, in the folder of its session.
const EVENT_LOG: &str = "events.jsonl";

/// The session file the event's `raw` payload points to, if it has one.
pub(super) fn transcript_path(agent: Agent, raw: &Value, root: Option<&Path>) -> Option<PathBuf> {
    match agent {
        Agent::Copilot | Agent::Junie => {
            let id = session_id(raw)?;
            Some(root?.join(id).join(EVENT_LOG))
        }
        Agent::Kiro => kiro_session::session_log(root?, session_id(raw)?),
        _ => non_empty_str(raw, "/transcript_path").map(PathBuf::from),
    }
}

/// The `transcripts` folder that holds a VS Code transcript. It and the
/// extension folder must be real folders, not links to another place.
pub(super) fn vscode_root(transcript: &Path) -> Option<PathBuf> {
    let folder = transcript.parent()?;
    let extension = folder.parent()?;
    let real_dir = |dir: &Path| std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir());
    (folder.file_name()? == "transcripts"
        && extension
            .file_name()?
            .to_str()?
            .eq_ignore_ascii_case("github.copilot-chat")
        && real_dir(folder)
        && real_dir(extension))
    .then(|| folder.to_path_buf())
}

/// Whether the helper will redact `path` for this event, so the hook can say so.
pub(super) fn redactable(agent: Agent, path: &Path, session_id: &str) -> bool {
    match agent {
        // The path is built from the session id; the agent may keep it elsewhere.
        // Copilot CLI creates the log after the hook on a new session's first
        // prompt, so its session folder is enough.
        Agent::Copilot => path.parent().is_some_and(|session| {
            std::fs::symlink_metadata(session).is_ok_and(|meta| meta.is_dir())
        }),
        Agent::Junie | Agent::Kiro => {
            std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
        }
        Agent::VsCode => vscode_root(path).is_some() && is_session_file(agent, path, session_id),
        _ => true,
    }
}

/// Whether `path` is the file the agent keeps session `session_id` in.
pub(super) fn is_session_file(agent: Agent, path: &Path, session_id: &str) -> bool {
    match agent {
        Agent::Copilot | Agent::Junie => {
            file_name(path) == Some(EVENT_LOG)
                && path.parent().and_then(file_name) == Some(session_id)
        }
        Agent::VsCode => file_name(path) == Some(&format!("{session_id}.jsonl")),
        Agent::Kiro => kiro_session::is_session_log(path, session_id),
        _ => false,
    }
}

fn file_name(path: &Path) -> Option<&str> {
    path.file_name()?.to_str()
}

/// The event's `session_id`, if it is a single plain file name.
fn session_id(raw: &Value) -> Option<&str> {
    let id = non_empty_str(raw, "/session_id")?;
    let mut parts = Path::new(id).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(part)), None) if part == id => Some(id),
        _ => None,
    }
}

fn non_empty_str<'a>(raw: &'a Value, pointer: &str) -> Option<&'a str> {
    raw.pointer(pointer)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;
    use yare::parameterized;

    /// GIVEN a Copilot CLI or Junie event
    /// WHEN its session file is looked up
    /// THEN it is `<root>/<session_id>/events.jsonl`, and nothing for a
    /// `session_id` that is not a plain file name.
    #[parameterized(
        uuid = { "69cc6a03-7034-4c49-8cf9-3805c292a15c", Some("/r/69cc6a03-7034-4c49-8cf9-3805c292a15c/events.jsonl") },
        parent = { "..", None },
        nested = { "a/b", None },
        trailing_slash = { "abc/", None },
        absolute = { "/etc", None },
        empty = { "", None },
    )]
    fn builds_the_event_log_path(session_id: &str, expected: Option<&str>) {
        let raw = json!({"session_id": session_id});
        for agent in [Agent::Copilot, Agent::Junie] {
            assert_eq!(
                transcript_path(agent, &raw, Some(Path::new("/r"))),
                expected.map(PathBuf::from)
            );
        }
    }

    /// GIVEN a VS Code transcript path
    /// WHEN its root is looked up
    /// THEN it is the `transcripts` folder of the Copilot Chat storage, and
    /// nothing elsewhere or through a link.
    #[parameterized(
        workspace = { "User/workspaceStorage/h/GitHub.copilot-chat/transcripts/s.jsonl", Some("User/workspaceStorage/h/GitHub.copilot-chat/transcripts") },
        lower_case = { "github.copilot-chat/transcripts/s.jsonl", Some("github.copilot-chat/transcripts") },
        other_folder = { "GitHub.copilot-chat/chatSessions/s.jsonl", None },
        other_extension = { "other/transcripts/s.jsonl", None },
        linked_folder = { "linked/GitHub.copilot-chat/transcripts/s.jsonl", None },
    )]
    fn finds_the_vscode_transcripts_folder(transcript: &str, expected: Option<&str>) {
        let base = tempfile::tempdir().expect("tempdir");
        let transcript = base.path().join(transcript);
        let folder = transcript.parent().expect("parent");
        if transcript.starts_with(base.path().join("linked")) {
            let target = base.path().join("elsewhere");
            std::fs::create_dir_all(&target).expect("mkdir");
            std::fs::create_dir_all(folder.parent().expect("parent")).expect("mkdir");
            std::os::unix::fs::symlink(&target, folder).expect("symlink");
        } else {
            std::fs::create_dir_all(folder).expect("mkdir");
        }
        assert_eq!(
            vscode_root(&transcript),
            expected.map(|root| base.path().join(root))
        );
    }

    /// GIVEN a path and a session id
    /// WHEN the helper checks that the path is that session's file
    /// THEN only the agent's own file name for that id passes.
    #[parameterized(
        copilot = { Agent::Copilot, "/r/s1/events.jsonl", true },
        junie = { Agent::Junie, "/r/s1/events.jsonl", true },
        copilot_other_session = { Agent::Copilot, "/r/s2/events.jsonl", false },
        junie_other_file = { Agent::Junie, "/r/s1/state.json", false },
        vscode = { Agent::VsCode, "/t/s1.jsonl", true },
        vscode_other_session = { Agent::VsCode, "/t/s2.jsonl", false },
        kiro = { Agent::Kiro, "/r/b/s1/messages.jsonl", true },
        kiro_events_log = { Agent::Kiro, "/r/s1/events.jsonl", false },
        cursor = { Agent::Cursor, "/r/s1/events.jsonl", false },
    )]
    fn checks_the_session_file_name(agent: Agent, path: &str, expected: bool) {
        assert_eq!(is_session_file(agent, Path::new(path), "s1"), expected);
    }
}
