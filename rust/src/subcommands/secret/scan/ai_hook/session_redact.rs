//! Removes the secrets the hook found from the agent's own session files.
//!
//! Agents write a tool's input and output to their session file around the
//! hook, some of it after the hook has returned. So the hook starts a detached
//! helper, this binary run with `dispatch::REDACT_SESSION_ARGS`, hands it the
//! values on a pipe and returns. The helper overwrites each value with as many
//! `*` bytes in place, then watches the file for a while to catch later copies.
//!
//! The agent only appends, and the helper writes only the bytes it changes in
//! complete lines it has read, so neither loses the other's writes. The file
//! keeps its length, its line offsets and valid JSON on every line.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dispatch::REDACT_SESSION_ARGS;
use crate::subcommands::secret::scan::ai_hook::api::Secret;
use crate::subcommands::secret::scan::ai_hook::payload::{AGENTS, Agent, Payload};

/// The smallest default pipe buffer (macOS): a job this size is written at
/// once, whether or not the helper reads it.
const MAX_JOB_SIZE: usize = 16 * 1024;

/// A shorter value can be a user name or a host part, which also appears in
/// unrelated text.
const MIN_VALUE_CHARS: usize = 8;

/// satori's `SECRET_PART_KEYS`: the match types worth redacting, most
/// sensitive first. A secret is redacted by its first match in this order.
const SECRET_PART_KEYS: &[&str] = &[
    "apikey",
    "client_secret",
    "private_key",
    "password",
    "token",
    "secret_key",
    "client_key",
    "access_token",
    "connection_string",
    "pub_key",
    "sub_key",
    "config_value",
    "secret_id",
    "link",
    "secret",
    "api_key",
    "api_secret",
    "refresh_token",
    "id_token",
    "passphrase",
    "encoded",
    "url",
];

/// How long the helper keeps watching the session file.
struct Watch {
    poll: Duration,
    /// Stop once the file has not grown for this long.
    idle: Duration,
    total: Duration,
}

const WATCH: Watch = Watch {
    poll: Duration::from_millis(100),
    idle: Duration::from_secs(10),
    total: Duration::from_secs(60),
};

/// What the hook hands the helper, on its stdin only.
#[derive(Serialize, Deserialize)]
struct Job {
    agent: String,
    transcript_path: PathBuf,
    /// Claude Code's transcript of the subagent that ran the tool, if one did.
    subagent_transcript_path: Option<PathBuf>,
    session_id: String,
    /// Plain-text copies of a tool output, such as Claude Code's large outputs.
    extra_files: Vec<PathBuf>,
    values: Vec<String>,
}

/// The agents whose session files the helper knows, on the systems it writes on.
fn supports(agent: Agent) -> bool {
    cfg!(unix) && matches!(agent, Agent::Claude | Agent::Codex | Agent::Cursor)
}

/// Starts the helper for `secrets` without waiting for it, and returns whether
/// it started. Best effort: the verdict never depends on it.
pub fn start(payloads: &[Payload], secrets: &[Secret]) -> bool {
    let Some(job) = job(payloads, secrets) else {
        return false;
    };
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let mut command = Command::new(exe);
    command.args(REDACT_SESSION_ARGS);
    spawn(command, &job).is_ok()
}

/// The serialized job for this event, or `None` when there is nothing to redact.
fn job(payloads: &[Payload], secrets: &[Secret]) -> Option<Vec<u8>> {
    let agent = payloads.first()?.agent;
    if !supports(agent) {
        return None;
    }
    // Payloads the hook derives from the event (a mentioned file, a `cat`) carry
    // no raw event, so take the one that does.
    let raw = payloads
        .iter()
        .map(|payload| &payload.raw)
        .find(|raw| non_empty_str(raw, "/transcript_path").is_some())?;
    let transcript_path = PathBuf::from(non_empty_str(raw, "/transcript_path")?);
    // Cursor names its session a conversation.
    let session_id = match agent {
        Agent::Cursor => non_empty_str(raw, "/conversation_id"),
        _ => non_empty_str(raw, "/session_id"),
    }
    .unwrap_or("");
    // The hook says it cleans the file, so the helper must accept it.
    if agent == Agent::Cursor
        && !super::cursor_transcript::is_transcript(&transcript_path, session_id)
    {
        return None;
    }
    let subagent_transcript_path = match (agent, non_empty_str(raw, "/agent_id")) {
        (Agent::Claude, Some(agent_id)) if !session_id.is_empty() => Some(
            transcript_path
                .parent()?
                .join(session_id)
                .join("subagents")
                .join(format!("agent-{agent_id}.jsonl")),
        ),
        _ => None,
    };
    let mut job = Job {
        agent: agent.name().into(),
        transcript_path,
        subagent_transcript_path,
        session_id: session_id.into(),
        extra_files: non_empty_str(raw, "/tool_response/persistedOutputPath")
            .map(PathBuf::from)
            .into_iter()
            .collect(),
        values: Vec::new(),
    };
    for value in secrets.iter().filter_map(most_sensitive) {
        job.values.push(value.into());
        if serde_json::to_vec(&job).ok()?.len() > MAX_JOB_SIZE {
            job.values.pop();
            break;
        }
    }
    if job.values.is_empty() {
        return None;
    }
    serde_json::to_vec(&job).ok()
}

fn non_empty_str<'a>(raw: &'a Value, pointer: &str) -> Option<&'a str> {
    raw.pointer(pointer)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// The match of `secret` to redact: the first of `SECRET_PART_KEYS`, or its only
/// match when none has one of those types. None when it is too short to redact.
fn most_sensitive(secret: &Secret) -> Option<&str> {
    SECRET_PART_KEYS
        .iter()
        .find_map(|key| secret.matches.iter().find(|m| m.match_type == *key))
        .or(match secret.matches.as_slice() {
            [only] => Some(only),
            _ => None,
        })
        .map(|m| m.value.as_str())
        .filter(|value| value.chars().count() >= MIN_VALUE_CHARS)
}

/// Runs `command` with `job` on its stdin, in a session of its own, and does
/// not wait for it.
fn spawn(mut command: Command, job: &[u8]) -> io::Result<()> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Out of the hook's process group: Codex kills that group on a timeout.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` is async-signal-safe and touches no memory of ours.
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    // The child is reparented when the hook exits a moment later.
    #[allow(clippy::zombie_processes)]
    let mut child = command.spawn()?;
    // Dropped once written, so the helper reads EOF.
    match child.stdin.take() {
        Some(mut pipe) => pipe.write_all(job),
        None => Ok(()),
    }
}

/// The helper: reads a job on stdin and redacts. Always exits 0 and prints
/// nothing, so no value can reach a terminal or a log.
pub fn run() -> i32 {
    let mut input = Vec::new();
    let _ = io::stdin()
        .lock()
        .take(MAX_JOB_SIZE as u64)
        .read_to_end(&mut input);
    if let Ok(job) = serde_json::from_slice::<Job>(&input) {
        redact_job(&job, &WATCH);
    }
    0
}

fn redact_job(job: &Job, watch: &Watch) {
    let Some(agent) = AGENTS.into_iter().find(|agent| agent.name() == job.agent) else {
        return;
    };
    #[cfg(unix)]
    let codex_home = (agent == Agent::Codex)
        .then(super::codex_sqlite::home)
        .flatten();
    #[cfg(not(unix))]
    let codex_home = None::<PathBuf>;
    if let Some(root) = session_root(agent) {
        redact_under(agent, job, &root, codex_home.as_deref(), watch);
    }
}

/// `codex_home` holds Codex's databases, whose copies of the thread are
/// redacted along with its rollout.
fn redact_under(agent: Agent, job: &Job, root: &Path, codex_home: Option<&Path>, watch: &Watch) {
    let needles = needles(&job.values);
    if needles.is_empty() {
        return;
    }
    for path in &job.extra_files {
        if let Some(file) = open_inside(path, root) {
            let _ = redact_range(&file, 0, &needles, Format::Text);
        }
    }
    if !is_session_file_name(agent, job) {
        return;
    }
    let transcript = open_inside(&job.transcript_path, root);
    let subagent = job
        .subagent_transcript_path
        .as_ref()
        .and_then(|path| open_inside(path, root));
    #[cfg(unix)]
    let mut codex = codex_home.map(|home| super::codex_sqlite::Thread::new(home, &job.session_id));
    #[cfg(unix)]
    let mut after_pass = || {
        if let Some(thread) = codex.as_mut() {
            thread.redact(&needles);
        }
    };
    #[cfg(not(unix))]
    let (_, mut after_pass) = (codex_home, || {});
    std::thread::scope(|scope| {
        if let Some(file) = &subagent {
            scope.spawn(|| watch_file(file, &needles, watch, &mut || {}));
        }
        if let Some(file) = &transcript {
            watch_file(file, &needles, watch, &mut after_pass);
        }
    });
    // Codex copies a flushed line a moment after writing it.
    #[cfg(unix)]
    if let Some(mut thread) = codex {
        thread.redact(&needles);
        thread.finish();
    }
}

/// The folder an agent keeps its sessions in; the helper writes nowhere else.
fn session_root(agent: Agent) -> Option<PathBuf> {
    let config_dir = |var: &str, default: &str| {
        std::env::var_os(var)
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .or_else(|| Some(dirs::home_dir()?.join(default)))
    };
    match agent {
        Agent::Claude => Some(config_dir("CLAUDE_CONFIG_DIR", ".claude")?.join("projects")),
        Agent::Codex => Some(config_dir("CODEX_HOME", ".codex")?.join("sessions")),
        Agent::Cursor => super::cursor_transcript::root(),
        _ => None,
    }
}

/// Whether the transcript is the event's own. Codex names a rollout
/// `rollout-<timestamp>-<session_id>.jsonl`, and the sessions folder holds
/// nothing else of the event's.
fn is_session_file_name(agent: Agent, job: &Job) -> bool {
    match agent {
        Agent::Codex => {
            !job.session_id.is_empty()
                && job
                    .transcript_path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(&format!("-{}.jsonl", job.session_id)))
        }
        Agent::Cursor => {
            super::cursor_transcript::is_transcript(&job.transcript_path, &job.session_id)
        }
        _ => true,
    }
}

/// `path` opened for reading and writing, if it is a regular file, not a
/// symlink, under `root`.
fn open_inside(path: &Path, root: &Path) -> Option<File> {
    if !std::fs::symlink_metadata(path).ok()?.file_type().is_file() {
        return None;
    }
    if !path
        .canonicalize()
        .ok()?
        .starts_with(root.canonicalize().ok()?)
    {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).ok()?;
    file.metadata().ok()?.is_file().then_some(file)
}

/// Each value as it can appear on disk: raw, JSON-escaped once, and twice (a
/// tool input kept as a JSON string inside a JSON record). Longest first, so a
/// whole escaped value goes before the raw value it contains.
pub(super) fn needles(values: &[String]) -> Vec<String> {
    let mut needles: Vec<String> = values
        .iter()
        .flat_map(|value| {
            let once = json_escaped(value);
            let twice = json_escaped(&once);
            [value.clone(), once, twice]
        })
        .collect();
    needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    needles.dedup();
    needles
}

fn json_escaped(text: &str) -> String {
    let quoted = Value::from(text).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Format {
    /// One JSON record per line; a line is redacted only once it is complete and
    /// only if it still parses afterwards.
    JsonLines,
    /// Written whole before the hook runs, so read up to its end and redacted as
    /// one piece: a raw value can span lines.
    Text,
}

/// Redacts every complete line written since the last pass, and runs
/// `after_pass` after each, until the file stops growing or the watch ends.
fn watch_file(file: &File, needles: &[String], watch: &Watch, after_pass: &mut dyn FnMut()) {
    let start = Instant::now();
    let mut grown_at = start;
    let mut seen = 0;
    let mut done = 0;
    loop {
        let Ok(len) = file.metadata().map(|meta| meta.len()) else {
            return;
        };
        // Shorter: no longer the append-only file the offsets were read from.
        if len < seen {
            return;
        }
        if len > seen {
            seen = len;
            match redact_range(file, done, needles, Format::JsonLines) {
                Ok(read) => done += read,
                Err(_) => return,
            }
            after_pass();
            // After the pass: a slow one must not use up the idle time.
            grown_at = Instant::now();
        }
        if grown_at.elapsed() >= watch.idle || start.elapsed() >= watch.total {
            return;
        }
        std::thread::sleep(watch.poll);
    }
}

/// Redacts the lines from `offset` and returns how many bytes it covered: up
/// to the last newline for JSON lines, everything for text.
fn redact_range(file: &File, offset: u64, needles: &[String], format: Format) -> io::Result<u64> {
    let mut bytes = Vec::new();
    let mut reader = file;
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_to_end(&mut bytes)?;
    let complete = match format {
        Format::JsonLines => bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1),
        Format::Text => bytes.len(),
    };
    let pieces: Vec<&[u8]> = match format {
        Format::JsonLines => bytes[..complete].split_inclusive(|&b| b == b'\n').collect(),
        Format::Text => vec![&bytes[..complete]],
    };
    let mut line_start = 0;
    for line in pieces {
        if let Some(redacted) = redact_line(line, needles, format) {
            write_changes(file, offset + line_start as u64, line, redacted.as_bytes())?;
        }
        line_start += line.len();
    }
    Ok(complete as u64)
}

/// `line` with every needle replaced by as many `*` bytes, or `None` when it
/// holds none or would no longer parse.
pub(super) fn redact_line(line: &[u8], needles: &[String], format: Format) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?;
    let redacted = needles.iter().fold(text.to_string(), |text, needle| {
        text.replace(needle.as_str(), &"*".repeat(needle.len()))
    });
    if redacted == text {
        return None;
    }
    if format == Format::JsonLines
        && serde_json::from_str::<serde::de::IgnoredAny>(&redacted).is_err()
    {
        return None;
    }
    Some(redacted)
}

/// Writes the runs of bytes where `redacted` differs from `original`, at
/// `offset`. Only those runs: a concurrent writer of other bytes keeps its own.
fn write_changes(file: &File, offset: u64, original: &[u8], redacted: &[u8]) -> io::Result<()> {
    let mut index = 0;
    while index < original.len() {
        if original[index] == redacted[index] {
            index += 1;
            continue;
        }
        let end = (index..original.len())
            .find(|&i| original[i] == redacted[i])
            .unwrap_or(original.len());
        write_at(file, &redacted[index..end], offset + index as u64)?;
        index = end;
    }
    Ok(())
}

#[cfg(unix)]
fn write_at(file: &File, bytes: &[u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, bytes, offset)
}

#[cfg(not(unix))]
fn write_at(_file: &File, _bytes: &[u8], _offset: u64) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::subcommands::secret::scan::ai_hook::payload::EventType;
    use serde_json::json;
    use std::fs;
    use yare::parameterized;

    const VALUE: &str = "ghp_FakeValue0123456789abcdefABCDEF\"q";

    const QUICK: Watch = Watch {
        poll: Duration::from_millis(5),
        idle: Duration::from_millis(300),
        total: Duration::from_secs(5),
    };

    fn secret(matches: &[(&str, &str)]) -> Secret {
        serde_json::from_value(json!({
            "type": "test",
            "matches": matches
                .iter()
                .map(|(match_type, value)| json!({"type": match_type, "match": value}))
                .collect::<Vec<_>>(),
        }))
        .expect("secret")
    }

    fn payload(agent: Agent, raw: Value) -> Payload {
        Payload {
            event_type: EventType::PostToolUse,
            tool: None,
            content: String::new(),
            identifier: String::new(),
            agent,
            cwd: String::new(),
            raw,
            read_range: None,
        }
    }

    fn job_for(transcript_path: &Path, session_id: &str, values: &[&str]) -> Job {
        Job {
            agent: Agent::Claude.name().into(),
            transcript_path: transcript_path.into(),
            subagent_transcript_path: None,
            session_id: session_id.into(),
            extra_files: Vec::new(),
            values: values.iter().map(|v| v.to_string()).collect(),
        }
    }

    /// GIVEN a value holding a quote
    /// WHEN its needles are built
    /// THEN they are the raw value and its once and twice JSON-escaped forms,
    /// longest first.
    #[test]
    fn needles_cover_raw_and_escaped_forms() {
        let needles = needles(&[VALUE.into()]);
        let once = VALUE.replace('"', "\\\"");
        let twice = VALUE.replace('"', "\\\\\\\"");
        assert_eq!(needles, vec![twice, once, VALUE.to_string()]);
    }

    /// GIVEN the matches of a secret
    /// WHEN the value to redact is chosen
    /// THEN it is the most sensitive match type, or the only match, and never a
    /// value under 8 characters.
    #[parameterized(
        token_over_host = { &[("host", "db.example.internal"), ("token", "tok_value_1")], Some("tok_value_1") },
        apikey_over_client_secret = { &[("client_secret", "cs_value_1"), ("apikey", "ak_value_1")], Some("ak_value_1") },
        single_unknown_type = { &[("connection_uri", "conn_ref_0123")], Some("conn_ref_0123") },
        several_unknown_types = { &[("host", "h"), ("port", "5432")], None },
        too_short = { &[("token", "tok_1")], None },
    )]
    fn picks_the_most_sensitive_match(matches: &[(&str, &str)], expected: Option<&str>) {
        assert_eq!(most_sensitive(&secret(matches)), expected);
    }

    /// GIVEN a Claude Code PostToolUse whose large output was saved to a file
    /// WHEN the hook builds the job
    /// THEN it names the transcript, the session and that file, and carries the
    /// values; a Vibe event or one without a transcript gives none.
    #[test]
    fn job_reads_the_session_files_from_the_event() {
        let raw = json!({
            "session_id": "abc",
            "transcript_path": "/h/.claude/projects/p/abc.jsonl",
            "agent_id": "a1",
            "tool_response": {"persistedOutputPath": "/h/.claude/projects/p/abc/tool-results/t.txt"},
        });
        let secrets = [secret(&[("apikey", VALUE)])];
        let bytes = job(&[payload(Agent::Claude, raw.clone())], &secrets).expect("job");
        let job: Job = serde_json::from_slice(&bytes).expect("job json");
        assert_eq!(job.agent, "claude-code");
        assert_eq!(job.session_id, "abc");
        assert_eq!(
            job.transcript_path,
            Path::new("/h/.claude/projects/p/abc.jsonl")
        );
        assert_eq!(
            job.subagent_transcript_path.as_deref(),
            Some(Path::new(
                "/h/.claude/projects/p/abc/subagents/agent-a1.jsonl"
            ))
        );
        assert_eq!(
            job.extra_files,
            vec![PathBuf::from(
                "/h/.claude/projects/p/abc/tool-results/t.txt"
            )]
        );
        assert_eq!(job.values, vec![VALUE.to_string()]);

        let codex = super::job(&[payload(Agent::Codex, raw.clone())], &secrets).expect("job");
        let codex: Job = serde_json::from_slice(&codex).expect("job json");
        assert_eq!(codex.subagent_transcript_path, None);
        assert!(super::job(&[payload(Agent::Vibe, raw)], &secrets).is_none());
        let no_transcript = json!({"session_id": "abc", "transcript_path": null});
        assert!(super::job(&[payload(Agent::Codex, no_transcript)], &secrets).is_none());
    }

    /// GIVEN more values than fit in a pipe buffer
    /// WHEN the hook builds the job
    /// THEN it stays within 16 KiB and drops the values past the cap.
    #[test]
    fn job_is_capped_to_one_pipe_buffer() {
        let raw = json!({"session_id": "s", "transcript_path": "/t.jsonl"});
        let secrets: Vec<Secret> = (0..100)
            .map(|i| secret(&[("apikey", &format!("{i:0>200}"))]))
            .collect();
        let bytes = job(&[payload(Agent::Codex, raw)], &secrets).expect("job");
        let job: Job = serde_json::from_slice(&bytes).expect("job json");
        assert!(bytes.len() <= MAX_JOB_SIZE);
        assert!(!job.values.is_empty() && job.values.len() < 100);
    }

    /// GIVEN a Claude Code session holding the value raw, in a tool input
    /// escaped twice, and in a large-output text file
    /// WHEN the helper runs
    /// THEN every copy becomes stars of the same length, each line still parses,
    /// and an unfinished last line is left alone.
    #[test]
    fn redacts_every_copy_in_place() {
        let root = tempfile::tempdir().expect("tempdir");
        let session = root.path().join("p/abc.jsonl");
        let output = root.path().join("p/abc/tool-results/t.txt");
        fs::create_dir_all(output.parent().expect("parent")).expect("mkdir");
        let tool_input = json!({"command": format!("echo {VALUE}")}).to_string();
        let lines = [
            json!({"type": "user", "message": format!("my key {VALUE}")}).to_string(),
            json!({"type": "assistant", "wireToolInputs": tool_input}).to_string(),
            json!({"type": "clean"}).to_string(),
        ];
        let partial = format!("{{\"type\": \"partial\", \"v\": \"{VALUE}");
        let original = format!("{}\n{partial}", lines.join("\n"));
        fs::write(&session, &original).expect("write");
        fs::write(&output, format!("line\n{VALUE}")).expect("write");

        let mut job = job_for(&session, "abc", &[VALUE]);
        job.extra_files.push(output.clone());
        redact_under(Agent::Claude, &job, root.path(), None, &QUICK);

        let redacted = fs::read_to_string(&session).expect("read");
        assert_eq!(redacted.len(), original.len());
        let (complete, tail) = redacted.rsplit_once('\n').expect("lines");
        assert_eq!(tail, partial);
        for line in complete.lines() {
            serde_json::from_str::<Value>(line).expect("valid JSON");
            assert!(!line.contains("FakeValue"), "{line}");
        }
        assert!(complete.contains("echo ****"));
        let text = fs::read_to_string(&output).expect("read");
        assert_eq!(text, format!("line\n{}", "*".repeat(VALUE.len())));
    }

    /// GIVEN a tool run by a Claude Code subagent, logged in its own transcript
    /// WHEN the helper runs
    /// THEN the value is redacted in both the main and the subagent transcript.
    #[test]
    fn redacts_the_subagent_transcript_too() {
        let root = tempfile::tempdir().expect("tempdir");
        let session = root.path().join("p/abc.jsonl");
        let subagent = root.path().join("p/abc/subagents/agent-a1.jsonl");
        fs::create_dir_all(subagent.parent().expect("parent")).expect("mkdir");
        let line = format!("{}\n", json!({"message": format!("key {VALUE}")}));
        fs::write(&session, &line).expect("write");
        fs::write(&subagent, &line).expect("write");

        let mut job = job_for(&session, "abc", &[VALUE]);
        job.subagent_transcript_path = Some(subagent.clone());
        redact_under(Agent::Claude, &job, root.path(), None, &QUICK);

        for path in [&session, &subagent] {
            let text = fs::read_to_string(path).expect("read");
            assert_eq!(text.len(), line.len());
            assert!(!text.contains("FakeValue"), "{}", path.display());
        }
    }

    /// GIVEN a large-output text file holding a value that spans lines
    /// WHEN the helper runs
    /// THEN the whole value becomes stars, newlines included.
    #[test]
    fn redacts_a_multi_line_value_in_text_output() {
        let root = tempfile::tempdir().expect("tempdir");
        let output = root.path().join("p/abc/tool-results/t.txt");
        fs::create_dir_all(output.parent().expect("parent")).expect("mkdir");
        let key = "-----BEGIN FAKE KEY-----\nMIIEfakefakefake\n-----END FAKE KEY-----";
        fs::write(&output, format!("before\n{key}\nafter\n")).expect("write");
        let mut job = job_for(&root.path().join("p/missing.jsonl"), "abc", &[key]);
        job.extra_files.push(output.clone());
        redact_under(Agent::Claude, &job, root.path(), None, &QUICK);
        assert_eq!(
            fs::read_to_string(&output).expect("read"),
            format!("before\n{}\nafter\n", "*".repeat(key.len()))
        );
    }

    /// GIVEN a session file the helper must not touch
    /// WHEN the helper runs on it
    /// THEN the file is unchanged.
    #[parameterized(
        outside_the_session_folder = { "outside" },
        a_symlink = { "symlink" },
        codex_rollout_of_another_session = { "codex" },
        codex_session_id_is_only_a_suffix = { "codex_suffix" },
    )]
    fn refuses_files_it_does_not_own(case: &str) {
        let base = tempfile::tempdir().expect("tempdir");
        let root = base.path().join("sessions");
        fs::create_dir_all(&root).expect("mkdir");
        let content = format!("{}\n", json!({"v": VALUE}));
        let outside = base.path().join("other.jsonl");
        fs::write(&outside, &content).expect("write");
        let (agent, path, session_id) = match case {
            "outside" => (Agent::Claude, outside.clone(), "abc"),
            "symlink" => {
                let link = root.join("abc.jsonl");
                std::os::unix::fs::symlink(&outside, &link).expect("symlink");
                (Agent::Claude, link, "abc")
            }
            _ => {
                let name = if case == "codex" { "other" } else { "xabc" };
                let rollout = root.join(format!("rollout-2026-12-09T10-00-00-{name}.jsonl"));
                fs::write(&rollout, &content).expect("write");
                (Agent::Codex, rollout, "abc")
            }
        };
        let mut job = job_for(&path, session_id, &[VALUE]);
        job.agent = agent.name().into();
        redact_under(agent, &job, &root, None, &QUICK);
        assert_eq!(fs::read_to_string(&path).expect("read"), content);
        assert_eq!(fs::read_to_string(&outside).expect("read"), content);
    }

    /// GIVEN a writer appending numbered JSON lines, some holding the value, as
    /// fast as it can
    /// WHEN the helper redacts the file meanwhile
    /// THEN every line is there, in order, valid JSON, without the value.
    #[test]
    fn concurrent_appends_are_kept() {
        let root = tempfile::tempdir().expect("tempdir");
        let rollout = root
            .path()
            .join("2026/12/09/rollout-2026-12-09T10-00-00-sess.jsonl");
        fs::create_dir_all(rollout.parent().expect("parent")).expect("mkdir");
        fs::write(&rollout, "").expect("create");
        let mut job = job_for(&rollout, "sess", &[VALUE]);
        job.agent = Agent::Codex.name().into();

        const LINES: usize = 20_000;
        let writer = {
            let rollout = rollout.clone();
            std::thread::spawn(move || {
                let mut file = OpenOptions::new()
                    .append(true)
                    .open(&rollout)
                    .expect("open");
                for n in 0..LINES {
                    let value = if n % 7 == 0 { VALUE } else { "clean" };
                    let line = json!({"n": n, "output": format!("{n} {value}")});
                    // Two writes, so the helper also sees half-written lines.
                    let text = format!("{line}\n");
                    let (head, tail) = text.split_at(text.len() / 2);
                    file.write_all(head.as_bytes()).expect("append");
                    file.write_all(tail.as_bytes()).expect("append");
                }
            })
        };
        redact_under(Agent::Codex, &job, root.path(), None, &QUICK);
        writer.join().expect("writer");

        let content = fs::read_to_string(&rollout).expect("read");
        let numbers: Vec<u64> = content
            .lines()
            .map(|line| {
                let record: Value = serde_json::from_str(line).expect("valid JSON");
                assert!(!line.contains("FakeValue"), "{line}");
                record["n"].as_u64().expect("n")
            })
            .collect();
        assert_eq!(numbers, (0..LINES as u64).collect::<Vec<_>>());
    }

    /// GIVEN a Codex rollout line holding the value, which Codex copies into
    /// its thread history after the line, while the rollout no longer grows
    /// WHEN the helper runs
    /// THEN the rollout and the copied row are both redacted.
    #[test]
    fn redacts_codex_rows_copied_after_the_rollout_line() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = tempfile::tempdir().expect("tempdir");
        let rollout = root.path().join("rollout-2026-12-09T10-00-00-sess.jsonl");
        let line = json!({"output": format!("ran {VALUE}")});
        fs::write(&rollout, format!("{line}\n")).expect("write");
        let database = home.path().join("thread_history_1.sqlite");
        rusqlite::Connection::open(&database)
            .expect("open")
            .execute_batch("CREATE TABLE thread_items (thread_id TEXT, item_json TEXT);")
            .expect("schema");
        let mut job = job_for(&rollout, "sess", &[VALUE]);
        job.agent = Agent::Codex.name().into();

        let codex = {
            let database = database.clone();
            let item = line.to_string();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                rusqlite::Connection::open(&database)
                    .expect("open")
                    .execute(
                        "INSERT INTO thread_items VALUES ('sess', ?1)",
                        rusqlite::params![item],
                    )
                    .expect("insert");
            })
        };
        redact_under(Agent::Codex, &job, root.path(), Some(home.path()), &QUICK);
        codex.join().expect("codex");

        assert!(
            !fs::read_to_string(&rollout)
                .expect("read")
                .contains("FakeValue")
        );
        let item: String = rusqlite::Connection::open(&database)
            .expect("open")
            .query_row("SELECT item_json FROM thread_items", [], |row| row.get(0))
            .expect("item");
        assert!(!item.contains("FakeValue"), "{item}");
    }

    /// GIVEN a Cursor postToolUse naming its conversation transcript, which
    /// holds the value in a tool input, and a reply quoting it appended later
    /// WHEN the hook builds the job and the helper runs
    /// THEN both copies become stars, every line still parses, and the
    /// transcript of another conversation in the same project is untouched.
    #[test]
    fn redacts_the_cursor_transcript() {
        let root = tempfile::tempdir().expect("tempdir");
        let id = "75fed8a8-2078-4e49-80d2-776b20d441c3";
        let folder = root.path().join("home-u-foo/agent-transcripts");
        let transcript = folder.join(id).join(format!("{id}.jsonl"));
        let other = folder.join("other/other.jsonl");
        for path in [&transcript, &other] {
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        }
        let tool_use = json!({"role": "assistant", "message": {"content": [
            {"type": "tool_use", "name": "Shell", "input": {"command": format!("echo {VALUE}")}},
        ]}});
        let line = |value: &Value| format!("{value}\n");
        fs::write(&transcript, line(&tool_use)).expect("write");
        fs::write(&other, line(&tool_use)).expect("write");

        let raw = json!({
            "conversation_id": id,
            "hook_event_name": "postToolUse",
            "cursor_version": "2.5.25",
            "transcript_path": transcript,
        });
        let bytes = job(
            &[payload(Agent::Cursor, raw)],
            &[secret(&[("apikey", VALUE)])],
        )
        .expect("job");
        let job: Job = serde_json::from_slice(&bytes).expect("job json");
        assert_eq!(job.session_id, id);

        let reply = json!({"role": "assistant", "message": {"content": [
            {"type": "text", "text": format!("The key is {VALUE}.")},
        ]}});
        let cursor = {
            let transcript = transcript.clone();
            let reply = line(&reply);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                let mut file = OpenOptions::new()
                    .append(true)
                    .open(&transcript)
                    .expect("open");
                file.write_all(reply.as_bytes()).expect("append");
            })
        };
        redact_under(Agent::Cursor, &job, root.path(), None, &QUICK);
        cursor.join().expect("cursor");

        let redacted = fs::read_to_string(&transcript).expect("read");
        assert_eq!(redacted.len(), line(&tool_use).len() + line(&reply).len());
        for line in redacted.lines() {
            serde_json::from_str::<Value>(line).expect("valid JSON");
            assert!(!line.contains("FakeValue"), "{line}");
        }
        assert_eq!(fs::read_to_string(&other).expect("read"), line(&tool_use));
    }

    /// GIVEN a command standing in for the helper
    /// WHEN the hook spawns it with a job
    /// THEN it reads the job on stdin and leads a process group of its own.
    #[test]
    fn spawn_detaches_and_pipes_the_job() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("out");
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "cat > \"$1\"; echo \"$$ $(ps -o pgid= -p $$)\" >> \"$1.pid\"",
            "sh",
        ]);
        command.arg(&out);
        spawn(command, b"the job").expect("spawn");
        let pid_file = out.with_extension("pid");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !pid_file.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(fs::read(&out).expect("job"), b"the job");
        let ids = fs::read_to_string(&pid_file).expect("pid");
        let ids: Vec<&str> = ids.split_whitespace().collect();
        assert_eq!(ids.len(), 2, "{ids:?}");
        assert_eq!(ids[0], ids[1]);
    }
}
