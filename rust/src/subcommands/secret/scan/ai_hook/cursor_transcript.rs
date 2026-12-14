//! Cursor's agent transcript: one JSON lines file per conversation,
//! `~/.cursor/projects/<project>/agent-transcripts/<id>/<id>.jsonl`. It holds
//! the prompts, the replies and the tool inputs, not the tool outputs.

use std::path::{Path, PathBuf};

/// The folder that holds the transcripts of every project.
pub(super) fn root() -> Option<PathBuf> {
    Some(dirs::home_dir()?.join(".cursor").join("projects"))
}

/// Whether `path` is the transcript of conversation `id`.
pub(super) fn is_transcript(path: &Path, id: &str) -> bool {
    fn name(path: Option<&Path>) -> Option<&str> {
        path?.file_name()?.to_str()
    }
    let folder = path.parent();
    !id.is_empty()
        && name(Some(path)) == Some(format!("{id}.jsonl").as_str())
        && name(folder) == Some(id)
        && name(folder.and_then(Path::parent)) == Some("agent-transcripts")
}

#[cfg(test)]
mod tests {
    use super::*;
    use yare::parameterized;

    const ID: &str = "75fed8a8-2078-4e49-80d2-776b20d441c3";

    /// GIVEN a path a Cursor event names as its transcript
    /// WHEN the helper checks it
    /// THEN only `agent-transcripts/<id>/<id>.jsonl` of that conversation passes.
    #[parameterized(
        transcript = { "p/agent-transcripts/{id}/{id}.jsonl", ID, true },
        another_conversation = { "p/agent-transcripts/{id}/{id}.jsonl", "37a17cfc-322c-47ab-88c5-e810f23f4739", false },
        legacy_text = { "p/agent-transcripts/{id}.txt", ID, false },
        subagent = { "p/agent-transcripts/{id}/subagents/{id}.jsonl", ID, false },
        other_folder = { "p/other/{id}/{id}.jsonl", ID, false },
        no_id = { "p/agent-transcripts/{id}/{id}.jsonl", "", false },
    )]
    fn accepts_only_the_conversation_transcript(path: &str, id: &str, expected: bool) {
        let path = PathBuf::from("/h/.cursor/projects").join(path.replace("{id}", ID));
        assert_eq!(is_transcript(&path, id), expected, "{}", path.display());
    }
}
