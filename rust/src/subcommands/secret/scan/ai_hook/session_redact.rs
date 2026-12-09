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

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::is_sharing_violation;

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
    session_id: String,
    /// Plain-text copies of a tool output, such as Claude Code's large outputs.
    extra_files: Vec<PathBuf>,
    values: Vec<String>,
}

/// The agents whose session files the helper knows, on the systems it writes on.
fn supports(agent: Agent) -> bool {
    cfg!(any(unix, windows)) && matches!(agent, Agent::Claude | Agent::Codex)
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
    let mut job = Job {
        agent: agent.name().into(),
        transcript_path: non_empty_str(raw, "/transcript_path")?.into(),
        session_id: non_empty_str(raw, "/session_id").unwrap_or("").into(),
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
    #[cfg(windows)]
    #[allow(clippy::zombie_processes)]
    let mut child = windows::spawn_detached(&mut command)?;
    #[cfg(not(windows))]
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
    if let Some(root) = session_root(agent) {
        redact_under(agent, job, &root, watch);
    }
}

fn redact_under(agent: Agent, job: &Job, root: &Path, watch: &Watch) {
    let needles = needles(&job.values);
    if needles.is_empty() {
        return;
    }
    let start = Instant::now();
    for path in &job.extra_files {
        if let Ok(file) = open_inside(path, root) {
            let _ = redact_range(&file, 0, &needles, Format::Text);
        }
    }
    if !is_session_file_name(agent, job) {
        return;
    }
    if let Some(file) = open_session_file(&job.transcript_path, root, watch, start) {
        watch_file(&file, &needles, watch, start);
    }
}

/// `open_inside`, tried again at each poll of the watch while the agent holds
/// the file without write sharing (Windows).
fn open_session_file(path: &Path, root: &Path, watch: &Watch, start: Instant) -> Option<File> {
    loop {
        match open_inside(path, root) {
            Err(err) if is_sharing_violation(&err) && start.elapsed() < watch.total => {
                std::thread::sleep(watch.poll);
            }
            result => return result.ok(),
        }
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
        _ => None,
    }
}

/// Codex names a rollout `rollout-<timestamp>-<session_id>.jsonl`, and the
/// sessions folder holds nothing else of the event's.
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
        _ => true,
    }
}

/// `path` opened for reading and writing, if it is a regular file, not a
/// symlink, under `root`.
fn open_inside(path: &Path, root: &Path) -> io::Result<File> {
    let refused = || io::Error::from(io::ErrorKind::PermissionDenied);
    if !std::fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(refused());
    }
    if !path.canonicalize()?.starts_with(root.canonicalize()?) {
        return Err(refused());
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    windows::share_and_no_follow(&mut options);
    let file = options.open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(refused())
    }
}

#[cfg(not(windows))]
fn is_sharing_violation(_err: &io::Error) -> bool {
    false
}

/// Each value as it can appear on disk: raw, JSON-escaped once, and twice (a
/// tool input kept as a JSON string inside a JSON record). Longest first, so a
/// whole escaped value goes before the raw value it contains.
fn needles(values: &[String]) -> Vec<String> {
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
enum Format {
    /// One JSON record per line; a line is redacted only once it is complete and
    /// only if it still parses afterwards.
    JsonLines,
    /// Written whole before the hook runs, so read up to its end and redacted as
    /// one piece: a raw value can span lines.
    Text,
}

/// Redacts every complete line written since the last pass, until the file
/// stops growing or the watch ends.
fn watch_file(file: &File, needles: &[String], watch: &Watch, start: Instant) {
    let mut grown_at = Instant::now();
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
            grown_at = Instant::now();
            match redact_range(file, done, needles, Format::JsonLines) {
                Ok(read) => done += read,
                Err(_) => return,
            }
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
fn redact_line(line: &[u8], needles: &[String], format: Format) -> Option<String> {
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

#[cfg(windows)]
fn write_at(file: &File, bytes: &[u8], offset: u64) -> io::Result<()> {
    windows::write_all_at(file, bytes, offset)
}

#[cfg(not(any(unix, windows)))]
fn write_at(_file: &File, _bytes: &[u8], _offset: u64) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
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
    /// values; a Cursor event or one without a transcript gives none.
    #[test]
    fn job_reads_the_session_files_from_the_event() {
        let raw = json!({
            "session_id": "abc",
            "transcript_path": "/h/.claude/projects/p/abc.jsonl",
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
            job.extra_files,
            vec![PathBuf::from(
                "/h/.claude/projects/p/abc/tool-results/t.txt"
            )]
        );
        assert_eq!(job.values, vec![VALUE.to_string()]);

        assert!(super::job(&[payload(Agent::Cursor, raw)], &secrets).is_none());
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
        redact_under(Agent::Claude, &job, root.path(), &QUICK);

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
        redact_under(Agent::Claude, &job, root.path(), &QUICK);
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
                #[cfg(unix)]
                std::os::unix::fs::symlink(&outside, &link).expect("symlink");
                // Needs Developer Mode or an elevated prompt.
                #[cfg(windows)]
                if std::os::windows::fs::symlink_file(&outside, &link).is_err() {
                    return;
                }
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
        redact_under(agent, &job, &root, &QUICK);
        assert_eq!(fs::read_to_string(&path).expect("read"), content);
        assert_eq!(fs::read_to_string(&outside).expect("read"), content);
    }

    /// GIVEN an agent holding the session file without sharing it for a moment
    /// WHEN the helper runs
    /// THEN it opens the file once released and redacts it.
    #[cfg(windows)]
    #[test]
    fn waits_while_the_agent_holds_the_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = tempfile::tempdir().expect("tempdir");
        let session = root.path().join("abc.jsonl");
        fs::write(&session, format!("{}\n", json!({"v": VALUE}))).expect("write");
        let held = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&session)
            .expect("hold");
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        redact_under(
            Agent::Claude,
            &job_for(&session, "abc", &[VALUE]),
            root.path(),
            &QUICK,
        );
        release.join().expect("release");
        assert!(
            !fs::read_to_string(&session)
                .expect("read")
                .contains("FakeValue")
        );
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
        redact_under(Agent::Codex, &job, root.path(), &QUICK);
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

    /// GIVEN a command standing in for the helper
    /// WHEN the hook spawns it with a job
    /// THEN it reads the job on stdin and leads a process group of its own.
    #[cfg(unix)]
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

    /// What a child run of `helper_outlives_the_hook_without_its_output`
    /// plays: the hook or the helper.
    const ROLE: &str = "GGSHIELD_TEST_SESSION_REDACT_ROLE";
    /// Where the helper copies the job it reads.
    const JOB_OUT: &str = "GGSHIELD_TEST_SESSION_REDACT_JOB_OUT";
    const HELPER_LIFETIME: Duration = Duration::from_secs(30);

    /// The test binary, running only `helper_outlives_the_hook_without_its_output`.
    fn this_test(role: &str) -> Command {
        let module = module_path!().split_once("::").expect("crate prefix").1;
        let mut command = Command::new(std::env::current_exe().expect("test binary"));
        command
            .args([
                "--exact",
                &format!("{module}::helper_outlives_the_hook_without_its_output"),
                "--nocapture",
            ])
            .env(ROLE, role);
        command
    }

    /// GIVEN an agent that reads a hook's stdout and stderr to their end
    /// WHEN the hook starts a helper that outlives it, then exits
    /// THEN the agent reads both ends at once, and the helper gets its job.
    #[test]
    fn helper_outlives_the_hook_without_its_output() {
        match std::env::var(ROLE).as_deref() {
            Ok("hook") => {
                spawn(this_test("helper"), b"the job").expect("spawn");
                return;
            }
            Ok("helper") => {
                let mut job = Vec::new();
                io::stdin().read_to_end(&mut job).expect("job");
                fs::write(std::env::var_os(JOB_OUT).expect("job out"), job).expect("write");
                std::thread::sleep(HELPER_LIFETIME);
                return;
            }
            _ => {}
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let job_out = dir.path().join("job");
        let start = Instant::now();
        let mut hook = this_test("hook")
            .env(JOB_OUT, &job_out)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("hook");
        let mut output = Vec::new();
        hook.stdout
            .take()
            .expect("stdout")
            .read_to_end(&mut output)
            .expect("stdout");
        hook.stderr
            .take()
            .expect("stderr")
            .read_to_end(&mut output)
            .expect("stderr");
        assert!(
            start.elapsed() < HELPER_LIFETIME / 2,
            "the hook's output stayed open for {:?}",
            start.elapsed()
        );
        assert!(hook.wait().expect("wait").success());

        let deadline = Instant::now() + Duration::from_secs(10);
        while fs::read(&job_out).ok().as_deref() != Some(b"the job".as_slice())
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(fs::read(&job_out).expect("job"), b"the job");
    }
}
