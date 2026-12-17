//! Removes a blocked Mistral Vibe tool call's arguments from a closed session.
//!
//! Vibe also keeps them in chunks and generation documents it checks by sha256
//! on open, so the helper rewrites them with new digests, holding Vibe's lease,
//! and writes nothing if any digest it reads does not match.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::Value;

use crate::subcommands::secret::scan::ai_hook::hash::sha256_hex;
use crate::subcommands::secret::scan::ai_hook::session_redact::{
    Format, open_inside, redact_line, redact_range,
};
use crate::subcommands::secret::scan::ai_hook::vibe_session::{
    Store, Wait, current_segment, files_in, is_sequence, redact_closed, session_folder,
};

/// The documents a manifest names. `interop_export` only before minor 3.
const DOCUMENTS: [&str; 4] = [
    "checkpoint",
    "runtime_state",
    "projection_state",
    "interop_export",
];

enum Outcome {
    /// Vibe holds the session, or may replay its journal: try again later.
    Open,
    Finished,
}

/// Waits until Vibe closes `session`, a folder under `root`, then removes the
/// values from it. Gives up after `wait.give_up` with the session still open.
pub(super) fn redact(session: &Path, root: &Path, needles: &[String], wait: &Wait) {
    if needles.is_empty() {
        return;
    }
    let Some(session) = session_folder(session, root) else {
        return;
    };
    let start = Instant::now();
    while start.elapsed() < wait.give_up {
        std::thread::sleep(wait.poll);
        if let Outcome::Finished = attempt(&session, root, needles) {
            return;
        }
    }
}

fn attempt(session: &Path, root: &Path, needles: &[String]) -> Outcome {
    // Checked before the lease too, so that a session left mid-turn does not
    // have its lease taken on every poll, which would make a resume fail.
    if let Outcome::Open = closed_segment(session) {
        return Outcome::Open;
    }
    let Some(_lease) = Lease::take(root, session) else {
        return Outcome::Open;
    };
    // Again under the lease: a Vibe may have published a generation since.
    let segment = match current_segment(session) {
        Store::Segment(segment) if segment_is_empty(session, &segment) => segment,
        Store::Unknown => return Outcome::Finished,
        Store::Segment(_) | Store::Unreadable => return Outcome::Open,
    };
    let Some(plan) = plan(session, root, needles) else {
        return Outcome::Finished;
    };
    if !plan.writes.is_empty() {
        if publish(&plan.writes).is_err() {
            return Outcome::Finished;
        }
        collect(session, &plan);
    }
    redact_closed(session, &segment, root, needles);
    redact_loose_files(session, root, needles);
    Outcome::Finished
}

/// `Finished` for a store the helper does not know, `Open` until the segment
/// `CURRENT` names is empty.
fn closed_segment(session: &Path) -> Outcome {
    match current_segment(session) {
        Store::Segment(segment) if segment_is_empty(session, &segment) => Outcome::Finished,
        Store::Unknown => Outcome::Finished,
        Store::Segment(_) | Store::Unreadable => Outcome::Open,
    }
}

/// Vibe replays a non-empty segment when it opens the session, and its records
/// are chained by hash: a session left that way stays as it is.
fn segment_is_empty(session: &Path, segment: &str) -> bool {
    fs::metadata(session.join("journal").join(segment)).is_ok_and(|meta| meta.len() == 0)
}

/// What the rewrite of the current generation writes, and what it keeps.
struct Plan {
    generation: String,
    /// Each file with its new content, `CURRENT` last.
    writes: Vec<(PathBuf, String)>,
    /// The chunks the new manifest names.
    named: HashSet<String>,
}

/// Reads the current generation, checks every digest, and plans its rewrite.
/// `None` when a digest does not match or a file is missing or not plain JSON.
fn plan(session: &Path, root: &Path, needles: &[String]) -> Option<Plan> {
    let current = read_document(&session.join("CURRENT"), root)?;
    let pointer: Value = serde_json::from_str(&current).ok()?;
    let generation = pointer
        .get("generation")?
        .as_str()
        .filter(|g| is_sequence(g))?;
    let folder = session.join("generations").join(generation);
    let manifest = read_document(&folder.join("manifest.json"), root)?;
    let manifest_sha256 = pointer.get("manifest_sha256")?.as_str()?;
    if sha256_hex(&manifest) != manifest_sha256 {
        return None;
    }
    let records: Value = serde_json::from_str(&manifest).ok()?;
    let mut writes = Vec::new();
    // Old digest, new digest.
    let mut renames = Vec::new();
    let mut named = HashSet::new();
    for key in DOCUMENTS {
        let Some(record) = records.get(key).filter(|record| !record.is_null()) else {
            if key == "interop_export" {
                continue;
            }
            return None;
        };
        for digest in record
            .get("chunks")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let digest = digest.as_str().filter(|digest| is_digest(digest))?;
            // A chunk stored only as `<digest>.json.gz` is missing here.
            let body = checked(
                &session.join("chunks").join(format!("{digest}.json")),
                root,
                digest,
            )?;
            let new = match redact_line(body.as_bytes(), needles, Format::JsonLines) {
                Some(redacted) => {
                    let new = sha256_hex(&redacted);
                    writes.push((session.join("chunks").join(format!("{new}.json")), redacted));
                    renames.push((digest.to_string(), new.clone()));
                    new
                }
                None => digest.to_string(),
            };
            named.insert(new);
        }
        let name = record
            .get("path")?
            .as_str()
            .filter(|name| is_file_name(name))?;
        let digest = record.get("sha256")?.as_str()?;
        let body = checked(&folder.join(name), root, digest)?;
        if let Some(redacted) = redact_line(body.as_bytes(), needles, Format::JsonLines) {
            renames.push((digest.to_string(), sha256_hex(&redacted)));
            writes.push((folder.join(name), redacted));
        }
    }
    if !renames.is_empty() {
        // Digests are quoted hex strings of one length: the rest stays byte for byte.
        let manifest = renames.iter().fold(manifest, |text, (old, new)| {
            text.replace(&format!("\"{old}\""), &format!("\"{new}\""))
        });
        let current = current.replace(
            &format!("\"{manifest_sha256}\""),
            &format!("\"{}\"", sha256_hex(&manifest)),
        );
        writes.push((folder.join("manifest.json"), manifest));
        writes.push((session.join("CURRENT"), current));
    }
    for (_, body) in &mut writes {
        body.push('\n');
    }
    Some(Plan {
        generation: generation.to_string(),
        writes,
        named,
    })
}

/// The document at `path` if its body hashes to `digest`.
fn checked(path: &Path, root: &Path, digest: &str) -> Option<String> {
    read_document(path, root).filter(|body| sha256_hex(body) == digest)
}

/// A stored document's body: the file without the newline that ends it, which
/// Vibe does not hash.
fn read_document(path: &Path, root: &Path) -> Option<String> {
    read(path, root)?.strip_suffix('\n').map(str::to_string)
}

fn read(path: &Path, root: &Path) -> Option<String> {
    let mut text = String::new();
    open_inside(path, root)
        .ok()?
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

fn is_digest(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_file_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains(['/', '\\'])
}

/// Writes every file beside its target first, then renames them in order, so
/// that a failed write leaves the store as it was.
fn publish(writes: &[(PathBuf, String)]) -> io::Result<()> {
    let mut staged = Vec::new();
    for (path, content) in writes {
        let temporary = temporary(path)?;
        staged.push((temporary.clone(), path));
        if let Err(error) = write_file(&temporary, content) {
            for (temporary, _) in &staged {
                let _ = fs::remove_file(temporary);
            }
            return Err(error);
        }
    }
    staged
        .into_iter()
        .try_for_each(|(temporary, path)| fs::rename(temporary, path))
}

fn temporary(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    Ok(path.with_file_name(format!(".{}.ggshield.tmp", name.to_string_lossy())))
}

/// Writes `content` beside `path`, then renames it over `path`, so a reader
/// sees the old file or the new one.
fn put(path: &Path, content: &str) -> io::Result<()> {
    let temporary = temporary(path)?;
    write_file(&temporary, content)?;
    fs::rename(&temporary, path)
}

fn write_file(path: &Path, content: &str) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()
}

/// Removes what only older generations name, which can still hold the values:
/// their folders, their chunks and the history index of those chunks.
fn collect(session: &Path, plan: &Plan) {
    for path in files_in(&session.join("generations")) {
        let name = path.file_name().and_then(|name| name.to_str());
        if name.is_some_and(|name| is_sequence(name) && name != plan.generation) {
            let _ = fs::remove_dir_all(&path);
        }
    }
    for folder in ["chunks", "history-index"] {
        for path in files_in(&session.join(folder)) {
            let digest = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| {
                    name.strip_suffix(".json.gz")
                        .or_else(|| name.strip_suffix(".json"))
                });
            if digest.is_some_and(|digest| is_digest(digest) && !plan.named.contains(digest)) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// The session's JSON files outside the store, such as the title in
/// `meta.json` and the preview in `listing-summary.json`.
fn redact_loose_files(session: &Path, root: &Path, needles: &[String]) {
    for path in files_in(session) {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.ends_with(".jsonl") {
            if let Ok(file) = open_inside(&path, root) {
                let _ = redact_range(&file, 0, needles, Format::JsonLines);
            }
        } else if name.ends_with(".json")
            && let Some(text) = read(&path, root)
            && let Some(redacted) = redact_line(text.as_bytes(), needles, Format::JsonLines)
        {
            let _ = put(&path, &redacted);
        }
    }
}

/// Vibe's lease on a session: an exclusive `flock` on
/// `<store>/active/<id>.lock`, taken under the lock on `active/.registry` as
/// Vibe takes it. While it is held, Vibe cannot open the session; dropping it
/// closes the file, which releases the lock.
struct Lease {
    _file: File,
}

impl Lease {
    /// The lease of `session`, a folder under `root`, if no one holds it.
    #[cfg(unix)]
    fn take(root: &Path, session: &Path) -> Option<Lease> {
        let active = root.parent()?.join("active");
        let id = session.file_name()?.to_str()?;
        let _registry = locked(&active.join(".registry"))?;
        Some(Lease {
            _file: locked(&active.join(format!("{id}.lock")))?,
        })
    }

    #[cfg(not(unix))]
    fn take(_root: &Path, _session: &Path) -> Option<Lease> {
        None
    }
}

/// `path`, created if missing as Vibe does, with an exclusive lock taken
/// without waiting.
#[cfg(unix)]
fn locked(path: &Path) -> Option<File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    // SAFETY: `flock` only reads the descriptor, which `file` keeps open.
    let status = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    (status == 0).then_some(file)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::subcommands::secret::scan::ai_hook::session_redact::needles;
    use serde_json::json;
    use std::time::Duration;

    const VALUE: &str = "mistral_FakeValue0123456789abcdef\"q";
    const ID: &str = "0a1b2c3d-session";

    const QUICK: Wait = Wait {
        poll: Duration::from_millis(5),
        give_up: Duration::from_secs(5),
    };

    /// A closed session in Vibe 3.2's store layout whose current generation, a
    /// predecessor and the journal hold a blocked `bash` call with the value.
    struct Session {
        _base: tempfile::TempDir,
        root: PathBuf,
        path: PathBuf,
        active: PathBuf,
    }

    /// Writes `value` as Vibe stores a document, newline-terminated, and
    /// returns the digest of its body.
    fn document(path: &Path, value: &Value) -> String {
        let body = value.to_string();
        fs::write(path, format!("{body}\n")).expect("write");
        sha256_hex(&body)
    }

    impl Session {
        fn new(minor: u64) -> Self {
            let base = tempfile::tempdir().expect("tempdir");
            let root = base.path().join("logs/session/unified");
            let path = root.join(ID);
            let active = base.path().join("logs/session/active");
            for folder in [
                "chunks",
                "journal",
                "history-index",
                "generations/0000000000000001",
                "generations/0000000000000003",
            ] {
                fs::create_dir_all(path.join(folder)).expect("mkdir");
            }
            fs::create_dir_all(&active).expect("mkdir");
            fs::write(active.join(".registry"), "").expect("registry");
            let session = Session {
                _base: base,
                root,
                path,
                active,
            };
            session.publish(minor);
            session
        }

        fn publish(&self, minor: u64) {
            // As Vibe 3.2 keeps a call: the arguments as `raw` JSON text, so the
            // value is escaped twice in the file.
            let call = json!({"kind": "tool_call", "name": "bash", "arguments": {
                "type": "json",
                "raw": json!({"command": format!("curl -H 'token: {VALUE}'")}).to_string(),
            }});
            let held = self.chunk(&json!([{"role": "user", "content": "deploy"}, call]));
            let clean = self.chunk(&json!([{"role": "assistant", "content": "blocked"}]));
            fs::write(
                self.path.join(format!("history-index/{held}.json")),
                json!({"chunk": held, "entries": [[VALUE]]}).to_string(),
            )
            .expect("skeleton");
            let folder = self.path.join("generations/0000000000000003");
            let checkpoint = document(
                &folder.join("checkpoint.json"),
                &json!({"context": {"messages": []}}),
            );
            let runtime = document(
                &folder.join("runtime-state.json"),
                &json!({"state": "idle"}),
            );
            let projection = document(
                &folder.join("projection-state.json"),
                &json!({"snapshot": {"entries": [{"title": "bash", "detail": format!("curl {VALUE}")}]}}),
            );
            let manifest = document(
                &folder.join("manifest.json"),
                &json!({
                    "checkpoint": {"checkpoint_version": 1, "chunks": [held, clean], "path": "checkpoint.json", "sha256": checkpoint},
                    "generation": "0000000000000003",
                    "interop_export": null,
                    "projection_state": {"chunks": null, "path": "projection-state.json", "sha256": projection},
                    "recovery_journal_segment": {"first_sequence": 4, "path": "journal/0000000000000004.jsonl"},
                    "runtime_state": {"path": "runtime-state.json", "sha256": runtime},
                    "snapshot_sequence": 3,
                }),
            );
            document(
                &self.path.join("CURRENT"),
                &json!({
                    "generation": "0000000000000003",
                    "manifest_sha256": manifest,
                    "session_id": ID,
                    "snapshot_sequence": 3,
                    "store_format": "mistral.vibe.unified-session-store/v1",
                    "store_format_minor": minor,
                }),
            );
            document(
                &self
                    .path
                    .join("generations/0000000000000001/checkpoint.json"),
                &json!({"context": {"messages": [call]}}),
            );
            fs::write(
                self.path.join("journal/0000000000000001.jsonl"),
                format!("{}\n", json!({"params": call})),
            )
            .expect("journal");
            fs::write(self.path.join("journal/0000000000000004.jsonl"), "").expect("segment");
            fs::write(
                self.path.join("meta.json"),
                format!(
                    "{{\n  \"title\": \"curl {}\"\n}}\n",
                    needles(&[VALUE.into()])[1]
                ),
            )
            .expect("meta");
        }

        /// Writes a pooled chunk of `items` and returns its digest.
        fn chunk(&self, items: &Value) -> String {
            let body = items.to_string();
            let digest = sha256_hex(&body);
            fs::write(
                self.path.join(format!("chunks/{digest}.json")),
                format!("{body}\n"),
            )
            .expect("chunk");
            digest
        }

        fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
            let mut files = Vec::new();
            let mut folders = vec![self.path.clone()];
            while let Some(folder) = folders.pop() {
                for path in files_in(&folder) {
                    if path.is_dir() {
                        folders.push(path);
                    } else {
                        let bytes = fs::read(&path).expect("read");
                        files.push((path, bytes));
                    }
                }
            }
            files.sort();
            files
        }

        fn holding_value(&self) -> Vec<PathBuf> {
            self.files()
                .into_iter()
                .filter(|(_, bytes)| String::from_utf8_lossy(bytes).contains("FakeValue"))
                .map(|(path, _)| path)
                .collect()
        }

        fn run(&self, wait: &Wait) {
            redact(&self.path, &self.root, &needles(&[VALUE.into()]), wait);
        }

        /// Holds the lease as a running Vibe does.
        fn hold_lease(&self) -> File {
            locked(&self.active.join(format!("{ID}.lock"))).expect("lease")
        }
    }

    /// Fails unless every digest of the current generation matches, as Vibe
    /// checks when it opens the session.
    fn assert_consistent(session: &Path) {
        let read = |path: &Path| {
            let text = fs::read_to_string(path).expect("read");
            text.strip_suffix('\n').expect("newline").to_string()
        };
        let current: Value = serde_json::from_str(&read(&session.join("CURRENT"))).expect("json");
        let folder = session
            .join("generations")
            .join(current["generation"].as_str().expect("generation"));
        let manifest = read(&folder.join("manifest.json"));
        assert_eq!(sha256_hex(&manifest), current["manifest_sha256"]);
        let records: Value = serde_json::from_str(&manifest).expect("json");
        for key in ["checkpoint", "runtime_state", "projection_state"] {
            let record = &records[key];
            let body = read(&folder.join(record["path"].as_str().expect("path")));
            assert_eq!(sha256_hex(&body), record["sha256"], "{key}");
            for digest in record["chunks"].as_array().into_iter().flatten() {
                let digest = digest.as_str().expect("digest");
                let body = read(&session.join(format!("chunks/{digest}.json")));
                assert_eq!(sha256_hex(&body), digest, "{key} chunk");
            }
        }
    }

    /// GIVEN a closed session holding a blocked call's arguments in a chunk, a
    /// document, the journal, an older generation, the history index and meta.json
    /// WHEN the helper runs
    /// THEN no file holds the value, every digest matches again, the other
    /// chunk keeps its name, and the current segment stays empty.
    #[test]
    fn rewrites_a_closed_session() {
        let session = Session::new(10);
        let before = session.files();
        session.run(&QUICK);

        assert_eq!(session.holding_value(), Vec::<PathBuf>::new());
        assert_consistent(&session.path);
        assert!(!session.path.join("generations/0000000000000001").exists());
        let chunks = files_in(&session.path.join("chunks"));
        assert_eq!(chunks.len(), 2);
        assert_eq!(
            chunks
                .iter()
                .filter(|chunk| before.iter().any(|(path, _)| path == *chunk))
                .count(),
            1,
            "the clean chunk keeps its name"
        );
        assert!(files_in(&session.path.join("history-index")).is_empty());
        let journal =
            fs::read_to_string(session.path.join("journal/0000000000000001.jsonl")).expect("read");
        serde_json::from_str::<Value>(&journal).expect("still JSON");
        let meta: Value =
            serde_json::from_slice(&fs::read(session.path.join("meta.json")).expect("read"))
                .expect("still JSON");
        assert!(
            meta["title"]
                .as_str()
                .expect("title")
                .starts_with("curl ***")
        );
        assert_eq!(
            fs::metadata(session.path.join("journal/0000000000000004.jsonl"))
                .expect("stat")
                .len(),
            0
        );
    }

    /// GIVEN a closed session that does not hold the value
    /// WHEN the helper runs
    /// THEN it changes nothing, older generations included.
    #[test]
    fn leaves_a_session_without_the_value_alone() {
        let session = Session::new(10);
        let before = session.files();
        redact(
            &session.path,
            &session.root,
            &needles(&["other_FakeValue_not_in_session".into()]),
            &QUICK,
        );
        assert_eq!(session.files(), before);
    }

    /// GIVEN a Vibe that holds the session's lease
    /// WHEN it releases it while the helper waits, or holds it until the helper
    /// gives up
    /// THEN the helper rewrites only after the release.
    #[yare::parameterized(
        released = { true },
        held_throughout = { false },
    )]
    fn waits_for_the_lease(released: bool) {
        let session = Session::new(10);
        let before = session.files();
        let lease = session.hold_lease();
        let wait = Wait {
            poll: Duration::from_millis(5),
            give_up: Duration::from_millis(if released { 5000 } else { 300 }),
        };
        let (path, root) = (session.path.clone(), session.root.clone());
        let helper = std::thread::spawn(move || {
            redact(&path, &root, &needles(&[VALUE.into()]), &wait);
        });
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(session.files(), before, "rewritten under a held lease");
        if released {
            drop(lease);
        }
        helper.join().expect("helper");
        assert_eq!(session.holding_value().is_empty(), released);
        if !released {
            assert_eq!(session.files(), before);
        }
    }

    /// GIVEN a store the helper cannot rewrite safely
    /// WHEN it runs
    /// THEN it writes nothing at all.
    #[yare::parameterized(
        chunk_digest_mismatch = { "chunk" },
        document_digest_mismatch = { "document" },
        manifest_digest_mismatch = { "manifest" },
        chunk_only_gzip = { "gzip" },
        newer_store_minor = { "minor" },
        journal_to_replay = { "journal" },
    )]
    fn refuses_what_it_cannot_check(case: &str) {
        let session = Session::new(if case == "minor" { 11 } else { 10 });
        let folder = session.path.join("generations/0000000000000003");
        let chunk = files_in(&session.path.join("chunks"))
            .into_iter()
            .find(|path| {
                fs::read_to_string(path)
                    .expect("read")
                    .contains("FakeValue")
            })
            .expect("chunk");
        let tamper = |path: &Path| {
            let text = fs::read_to_string(path).expect("read");
            fs::write(path, text.replacen('}', " }", 1)).expect("write");
        };
        match case {
            "chunk" => tamper(&chunk),
            "document" => tamper(&folder.join("projection-state.json")),
            "manifest" => tamper(&folder.join("manifest.json")),
            "gzip" => {
                let mut gz = chunk.clone().into_os_string();
                gz.push(".gz");
                fs::rename(&chunk, gz).expect("rename");
            }
            "journal" => fs::write(
                session.path.join("journal/0000000000000004.jsonl"),
                format!("{}\n", json!({"body": VALUE})),
            )
            .expect("journal"),
            _ => {}
        }
        let before = session.files();
        session.run(&Wait {
            poll: Duration::from_millis(5),
            give_up: Duration::from_millis(200),
        });
        assert_eq!(session.files(), before, "{case}");
    }
}
