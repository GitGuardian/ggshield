//! The session redaction helper's rule for Mistral Vibe.
//!
//! A Vibe session is a folder. Vibe appends each record to the current journal
//! segment, hashed and chained to the one before, and at the end of a turn
//! writes a new generation from memory (chunks, manifest, `CURRENT`) that names
//! a new, empty segment. A withheld tool output is only in the journal. Vibe
//! replays the current segment when it restarts after a crash, so an edit there
//! can make the session unreadable. The helper waits until `CURRENT` names a
//! later segment, then redacts the earlier segments and the saved outputs in
//! `tool-results/`. It never writes chunks, generations, `CURRENT` or the
//! current segment, which Vibe checks against their hashes.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::subcommands::secret::scan::ai_hook::session_redact::{
    Format, open_inside, redact_range,
};

const STORE_FORMAT: &str = "mistral.vibe.unified-session-store/v1";

/// The newest `store_format_minor` checked against a live Vibe. A later minor
/// may change what a segment holds or who reads it, so the helper leaves it.
const MAX_STORE_FORMAT_MINOR: u64 = 10;

#[derive(Clone, Copy)]
pub(super) struct Wait {
    pub poll: Duration,
    /// Without a new generation by then, the turn never ended or Vibe crashed,
    /// and the value stays: a corrupt session is worse.
    pub give_up: Duration,
}

pub(super) const WAIT: Wait = Wait {
    poll: Duration::from_millis(100),
    give_up: Duration::from_secs(30 * 60),
};

/// What `CURRENT` and its manifest say.
pub(super) enum Store {
    /// The file name of the journal segment Vibe appends to.
    Segment(String),
    /// A format the helper does not know.
    Unknown,
    /// Missing or invalid, such as a session that was deleted or moved.
    Unreadable,
}

/// Whether `session` is a folder under `root` holding a store the helper can
/// redact, so the block message can say it will be.
pub(super) fn redactable(session: &Path, root: &Path) -> bool {
    session_folder(session, root)
        .is_some_and(|session| matches!(current_segment(&session), Store::Segment(_)))
}

/// Waits for Vibe to close the journal segment it writes to now, then redacts
/// the closed segments and the saved outputs of `session`, a folder under `root`.
pub(super) fn redact(session: &Path, root: &Path, needles: &[String], wait: &Wait) {
    if needles.is_empty() {
        return;
    }
    let Some(session) = session_folder(session, root) else {
        return;
    };
    let Store::Segment(open) = current_segment(&session) else {
        return;
    };
    // The turn may have ended before the helper started, which closed the
    // segment holding the value already.
    redact_closed(&session, &open, root, needles);
    let start = Instant::now();
    while start.elapsed() < wait.give_up {
        std::thread::sleep(wait.poll);
        match current_segment(&session) {
            Store::Unknown => return,
            Store::Segment(current) if current > open => {
                redact_closed(&session, &current, root, needles);
                return;
            }
            Store::Segment(_) | Store::Unreadable => {}
        }
    }
}

/// `session`, canonical, if it is a folder, not a symlink, strictly under `root`.
pub(super) fn session_folder(session: &Path, root: &Path) -> Option<PathBuf> {
    if !fs::symlink_metadata(session).ok()?.is_dir() {
        return None;
    }
    let session = session.canonicalize().ok()?;
    let root = root.canonicalize().ok()?;
    (session != root && session.starts_with(&root)).then_some(session)
}

pub(super) fn current_segment(session: &Path) -> Store {
    let Some(current) = fs::read(session.join("CURRENT"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return Store::Unreadable;
    };
    let format = current.get("store_format").and_then(Value::as_str);
    // Absent on the first minor.
    let minor = current
        .get("store_format_minor")
        .map_or(Some(1), Value::as_u64);
    if format != Some(STORE_FORMAT) || minor.is_none_or(|minor| minor > MAX_STORE_FORMAT_MINOR) {
        return Store::Unknown;
    }
    segment_of(session, &current).map_or(Store::Unreadable, Store::Segment)
}

/// The journal segment the manifest of `current` names.
fn segment_of(session: &Path, current: &Value) -> Option<String> {
    let generation = current.get("generation")?.as_str()?;
    if !is_sequence(generation) {
        return None;
    }
    let manifest_path = session
        .join("generations")
        .join(generation)
        .join("manifest.json");
    let manifest: Value = serde_json::from_slice(&fs::read(manifest_path).ok()?).ok()?;
    let segment = manifest
        .pointer("/recovery_journal_segment/path")?
        .as_str()?
        .strip_prefix("journal/")?;
    is_segment_name(segment).then(|| segment.to_string())
}

/// Vibe's 16-digit sequence numbers, which sort as text in numeric order.
pub(super) fn is_sequence(name: &str) -> bool {
    name.len() == 16 && name.bytes().all(|b| b.is_ascii_digit())
}

fn is_segment_name(name: &str) -> bool {
    name.strip_suffix(".jsonl").is_some_and(is_sequence)
}

/// Redacts every segment older than `current` and every saved output. Vibe
/// never appends to an older segment again.
pub(super) fn redact_closed(session: &Path, current: &str, root: &Path, needles: &[String]) {
    for path in files_in(&session.join("journal")) {
        let closed = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| is_segment_name(name) && name < current);
        if closed && let Some(file) = open_inside(&path, root) {
            let _ = redact_range(&file, 0, needles, Format::JsonLines);
        }
    }
    // A large output Vibe saved for the model to read back, written whole.
    for path in files_in(&session.join("tool-results")) {
        if let Some(file) = open_inside(&path, root) {
            let _ = redact_range(&file, 0, needles, Format::Text);
        }
    }
}

pub(super) fn files_in(folder: &Path) -> Vec<PathBuf> {
    fs::read_dir(folder)
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::subcommands::secret::scan::ai_hook::session_redact::needles;
    use serde_json::json;
    use std::fs::OpenOptions;
    use std::io::Write;

    const VALUE: &str = "mistral_FakeValue0123456789abcdef\"q";

    const QUICK: Wait = Wait {
        poll: Duration::from_millis(5),
        give_up: Duration::from_secs(5),
    };

    /// A session folder in Vibe 3.2's unified store layout.
    struct Store {
        _base: tempfile::TempDir,
        root: PathBuf,
        session: PathBuf,
    }

    impl Store {
        fn new() -> Self {
            let base = tempfile::tempdir().expect("tempdir");
            let root = base.path().join("logs/session/unified");
            let session = root.join("0a1b2c3d-session");
            fs::create_dir_all(session.join("journal")).expect("mkdir");
            fs::create_dir_all(session.join("chunks")).expect("mkdir");
            let store = Store {
                _base: base,
                root,
                session,
            };
            store.publish(0, 10);
            store
        }

        /// Writes generation `sequence` and points `CURRENT` at it, as Vibe does
        /// at the end of a turn: generation first, then its segment, then `CURRENT`.
        fn publish(&self, sequence: u64, minor: u64) {
            let generation = format!("{sequence:016}");
            let segment = format!("journal/{:016}.jsonl", sequence + 1);
            let checkpoint = json!({"messages": ["clean"]}).to_string();
            let checkpoint_sha =
                crate::subcommands::secret::scan::ai_hook::hash::sha256_hex(&checkpoint);
            fs::write(
                self.session.join(format!("chunks/{checkpoint_sha}.json")),
                &checkpoint,
            )
            .expect("chunk");
            let folder = self.session.join("generations").join(&generation);
            fs::create_dir_all(&folder).expect("mkdir");
            let manifest = json!({
                "manifest_version": 1,
                "generation": generation,
                "snapshot_sequence": sequence,
                "checkpoint": {"path": "checkpoint.json", "sha256": checkpoint_sha, "chunks": [checkpoint_sha]},
                "recovery_journal_segment": {"path": segment, "first_sequence": sequence + 1},
            })
            .to_string();
            fs::write(folder.join("manifest.json"), &manifest).expect("manifest");
            fs::write(self.session.join(&segment), "").expect("segment");
            let current = json!({
                "store_format": STORE_FORMAT,
                "store_format_minor": minor,
                "session_id": "0a1b2c3d-session",
                "generation": generation,
                "snapshot_sequence": sequence,
                "manifest_sha256": crate::subcommands::secret::scan::ai_hook::hash::sha256_hex(&manifest),
            });
            fs::write(self.session.join("CURRENT"), current.to_string()).expect("CURRENT");
        }

        fn segment(&self, sequence: u64) -> PathBuf {
            self.session.join(format!("journal/{sequence:016}.jsonl"))
        }

        /// Appends a hashed journal record holding `text`, as Vibe logs a tool
        /// result: the output as a JSON string inside the record.
        fn append(&self, sequence: u64, text: &str) {
            let body = json!({"kind": "tool_result", "output": text}).to_string();
            let record = json!({
                "body": body,
                "record_sha256": crate::subcommands::secret::scan::ai_hook::hash::sha256_hex(&body),
            });
            let mut file = OpenOptions::new()
                .append(true)
                .open(self.segment(sequence))
                .expect("open segment");
            writeln!(file, "{record}").expect("append");
        }

        /// Every file of the session but the closed segments and saved outputs,
        /// with its content.
        fn hashed_files(&self) -> Vec<(PathBuf, Vec<u8>)> {
            let mut files = Vec::new();
            let mut folders = vec![self.session.clone()];
            while let Some(folder) = folders.pop() {
                for path in files_in(&folder) {
                    if path.is_dir() {
                        folders.push(path);
                    } else if !path.starts_with(self.session.join("tool-results"))
                        && !path.starts_with(self.session.join("journal"))
                    {
                        files.push((path.clone(), fs::read(&path).expect("read")));
                    }
                }
            }
            files.sort();
            files
        }
    }

    fn run(store: &Store, wait: &Wait) -> std::thread::JoinHandle<()> {
        let (session, root) = (store.session.clone(), store.root.clone());
        let needles = needles(&[VALUE.to_string()]);
        let wait = *wait;
        std::thread::spawn(move || redact(&session, &root, &needles, &wait))
    }

    fn holds_value(path: &Path) -> bool {
        let text = fs::read_to_string(path).expect("read");
        text.contains("FakeValue")
    }

    /// GIVEN a withheld output in the segment Vibe writes to, and a large copy
    /// saved in tool-results
    /// WHEN the turn ends and Vibe publishes a generation with a new segment
    /// THEN the old segment and the saved copy hold stars of the same length,
    /// each journal line still parses, and the new segment, chunks, generations
    /// and CURRENT are unchanged.
    #[test]
    fn redacts_the_old_segment_once_the_manifest_moves_on() {
        let store = Store::new();
        store.append(1, "clean output");
        store.append(1, &format!("token={VALUE}"));
        let saved = store
            .session
            .join("tool-results/bash_call1-0123456789abcdef.txt");
        fs::create_dir_all(saved.parent().expect("parent")).expect("mkdir");
        fs::write(&saved, format!("head\n{VALUE}\ntail\n")).expect("saved");
        let helper = run(&store, &QUICK);
        std::thread::sleep(Duration::from_millis(100));
        // Late copies land in the same segment until the turn ends.
        store.append(1, VALUE);
        let len = fs::metadata(store.segment(1)).expect("stat").len();
        store.publish(3, 10);
        store.append(4, &format!("next turn {VALUE}"));
        let hashed = store.hashed_files();
        helper.join().expect("helper");

        let after = fs::read_to_string(store.segment(1)).expect("read");
        assert!(!after.contains("FakeValue"), "{after}");
        assert_eq!(after.len() as u64, len);
        assert_eq!(after.lines().count(), 3);
        for line in after.lines() {
            serde_json::from_str::<Value>(line).expect("valid JSON");
        }
        assert_eq!(
            fs::read_to_string(&saved).expect("read"),
            format!("head\n{}\ntail\n", "*".repeat(VALUE.len()))
        );
        assert!(holds_value(&store.segment(4)), "the active segment changed");
        assert_eq!(store.hashed_files(), hashed);
    }

    /// GIVEN a turn that ended before the helper started, so the value sits in
    /// a segment Vibe already closed
    /// WHEN the helper starts
    /// THEN it redacts that segment at once, without waiting for another fold.
    #[test]
    fn redacts_a_segment_closed_before_it_started() {
        let store = Store::new();
        store.append(1, VALUE);
        store.publish(3, 10);
        let wait = Wait {
            poll: Duration::from_millis(5),
            give_up: Duration::from_millis(50),
        };
        run(&store, &wait).join().expect("helper");
        assert!(!holds_value(&store.segment(1)));
    }

    /// GIVEN a `CURRENT` that cannot be read for a moment during the turn
    /// WHEN the turn then ends
    /// THEN the helper keeps waiting and redacts the closed segment.
    #[test]
    fn retries_an_unreadable_current() {
        let store = Store::new();
        store.append(1, VALUE);
        let helper = run(&store, &QUICK);
        std::thread::sleep(Duration::from_millis(50));
        fs::write(store.session.join("CURRENT"), "{").expect("write");
        std::thread::sleep(Duration::from_millis(50));
        store.publish(3, 10);
        helper.join().expect("helper");
        assert!(!holds_value(&store.segment(1)));
    }

    /// GIVEN a session folder with a known store, a newer one, and no store
    /// WHEN the hook asks whether it can be redacted
    /// THEN only the known store can.
    #[test]
    fn redactable_only_with_a_known_store() {
        let store = Store::new();
        assert!(redactable(&store.session, &store.root));
        store.publish(1, 11);
        assert!(!redactable(&store.session, &store.root));
        let empty = store.root.join("empty");
        fs::create_dir_all(&empty).expect("mkdir");
        assert!(!redactable(&empty, &store.root));
    }

    /// GIVEN a withheld output in the segment Vibe writes to
    /// WHEN no new generation comes before the helper gives up (Vibe was killed
    /// before its end-of-turn fold)
    /// THEN the helper writes nothing.
    #[test]
    fn never_touches_the_active_segment() {
        let store = Store::new();
        store.append(1, VALUE);
        let files = store.hashed_files();
        let wait = Wait {
            poll: Duration::from_millis(5),
            give_up: Duration::from_millis(200),
        };
        run(&store, &wait).join().expect("helper");
        assert!(holds_value(&store.segment(1)));
        assert_eq!(store.hashed_files(), files);
    }

    /// GIVEN a store whose format the helper does not know, at the start or
    /// only once the turn ends
    /// WHEN the turn ends
    /// THEN the helper writes nothing.
    #[yare::parameterized(
        newer_minor = { "minor" },
        other_format = { "format" },
        newer_minor_at_the_fold = { "minor_at_fold" },
    )]
    fn unknown_store_format_writes_nothing(case: &str) {
        let store = Store::new();
        store.append(1, VALUE);
        let current = store.session.join("CURRENT");
        let mut document: Value =
            serde_json::from_slice(&fs::read(&current).expect("read")).expect("json");
        match case {
            "minor" => document["store_format_minor"] = json!(11),
            "format" => document["store_format"] = json!("mistral.vibe.unified-session-store/v2"),
            _ => {}
        }
        fs::write(&current, document.to_string()).expect("write");

        let helper = run(&store, &QUICK);
        std::thread::sleep(Duration::from_millis(100));
        store.publish(1, if case == "minor_at_fold" { 12 } else { 10 });
        helper.join().expect("helper");
        assert!(holds_value(&store.segment(1)), "{case}");
    }

    /// GIVEN a transcript path the helper must not follow
    /// WHEN the turn ends
    /// THEN nothing is written.
    #[yare::parameterized(
        outside_the_unified_folder = { "outside" },
        a_symlinked_session = { "symlink" },
    )]
    fn refuses_folders_it_does_not_own(case: &str) {
        let store = Store::new();
        store.append(1, VALUE);
        let base = store.root.parent().expect("parent").to_path_buf();
        let (session, root) = match case {
            "outside" => (store.session.clone(), base.join("elsewhere")),
            _ => {
                let link = store.root.join("linked");
                std::os::unix::fs::symlink(&store.session, &link).expect("symlink");
                (link, store.root.clone())
            }
        };
        fs::create_dir_all(&root).expect("mkdir");
        let needles = needles(&[VALUE.to_string()]);
        let helper = std::thread::spawn(move || redact(&session, &root, &needles, &QUICK));
        std::thread::sleep(Duration::from_millis(100));
        store.publish(1, 10);
        helper.join().expect("helper");
        assert!(holds_value(&store.segment(1)), "{case}");
    }
}
