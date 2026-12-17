//! Where Kiro keeps a session, under `<KIRO_HOME or ~/.kiro>/sessions`.
//!
//! The v3 engine writes `<bucket>/<session_id>/messages.jsonl`, the bucket being
//! a hash of all the session's workspace folders, which the payload does not
//! list; the v2 engine writes `cli/<session_id>.jsonl`. Both append one JSON
//! record per line.

use std::path::{Path, PathBuf};

const V3_LOG: &str = "messages.jsonl";
const V2_FOLDER: &str = "cli";

/// The log of session `session_id` under `root`, if exactly one exists.
pub(super) fn session_log(root: &Path, session_id: &str) -> Option<PathBuf> {
    let v2 = root.join(V2_FOLDER).join(format!("{session_id}.jsonl"));
    let v3 = std::fs::read_dir(root)
        .ok()?
        .flatten()
        .map(|bucket| bucket.path().join(session_id).join(V3_LOG));
    let mut found = std::iter::once(v2)
        .chain(v3)
        .filter(|path| std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()));
    match (found.next(), found.next()) {
        (Some(path), None) => Some(path),
        _ => None,
    }
}

/// Whether `path` has the name of session `session_id`'s log.
pub(super) fn is_session_log(path: &Path, session_id: &str) -> bool {
    let name = |path: &Path| path.file_name()?.to_str().map(str::to_owned);
    let parent = path.parent();
    match name(path).as_deref() {
        Some(V3_LOG) => parent.and_then(name).as_deref() == Some(session_id),
        Some(file) => {
            file == format!("{session_id}.jsonl")
                && parent.and_then(name).as_deref() == Some(V2_FOLDER)
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use yare::parameterized;

    /// GIVEN a Kiro sessions folder
    /// WHEN the log of a session is looked up
    /// THEN it is the v3 log in whichever bucket holds it, or the v2 log, and
    /// nothing when it is missing, ambiguous or a link.
    #[parameterized(
        v3 = { &["e9671acd244849c5/sess_1/messages.jsonl"], "sess_1", Some("e9671acd244849c5/sess_1/messages.jsonl") },
        v3_other_bucket = { &["aaaa/sess_2/messages.jsonl", "bbbb/sess_1/messages.jsonl"], "sess_1", Some("bbbb/sess_1/messages.jsonl") },
        v2 = { &["cli/1111-2222.json", "cli/1111-2222.jsonl"], "1111-2222", Some("cli/1111-2222.jsonl") },
        missing = { &["aaaa/sess_2/messages.jsonl"], "sess_1", None },
        in_two_buckets = { &["aaaa/sess_1/messages.jsonl", "bbbb/sess_1/messages.jsonl"], "sess_1", None },
        link = { &["link:aaaa/sess_1/messages.jsonl"], "sess_1", None },
    )]
    fn finds_the_session_log(files: &[&str], session_id: &str, expected: Option<&str>) {
        let base = tempfile::tempdir().expect("tempdir");
        let root = base.path().join("sessions");
        for file in files {
            let (link, file) = match file.strip_prefix("link:") {
                Some(file) => (true, file),
                None => (false, *file),
            };
            let path = root.join(file);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            if link {
                let target = base.path().join("elsewhere.jsonl");
                fs::write(&target, "{}\n").expect("write");
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &path).expect("symlink");
                // Needs Developer Mode or an elevated prompt.
                #[cfg(windows)]
                if std::os::windows::fs::symlink_file(&target, &path).is_err() {
                    return;
                }
            } else {
                fs::write(&path, "{}\n").expect("write");
            }
        }
        assert_eq!(
            session_log(&root, session_id),
            expected.map(|file| root.join(file))
        );
    }

    /// GIVEN a path and a session id
    /// WHEN the helper checks that the path is that session's Kiro log
    /// THEN only the v3 or v2 log name of that id passes.
    #[parameterized(
        v3 = { "/r/b/sess_1/messages.jsonl", true },
        v2 = { "/r/cli/sess_1.jsonl", true },
        v3_other_session = { "/r/b/sess_2/messages.jsonl", false },
        v3_metadata = { "/r/b/sess_1/session.json", false },
        v2_metadata = { "/r/cli/sess_1.json", false },
        v2_outside_cli = { "/r/b/sess_1.jsonl", false },
    )]
    fn checks_the_session_log_name(path: &str, expected: bool) {
        assert_eq!(is_session_log(Path::new(path), "sess_1"), expected);
    }
}
