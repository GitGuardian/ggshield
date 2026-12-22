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
//! keeps its length, its line offsets and valid JSON on every line. A copy the
//! agent writes whole is changed only if it reads the same just before the write.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dispatch::REDACT_SESSION_ARGS;
use crate::subcommands::secret::scan::ai_hook::api::Secret;
use crate::subcommands::secret::scan::ai_hook::payload::{AGENTS, Agent, EventType, Payload};
use crate::subcommands::secret::scan::ai_hook::{
    junie_logs, session_copies, session_paths, vibe, vibe_session, vibe_store,
};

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
    /// Claude Code's transcript of the subagent that ran the tool, if one did.
    subagent_transcript_path: Option<PathBuf>,
    session_id: String,
    /// Plain-text copies of a tool output, such as Claude Code's large outputs.
    extra_files: Vec<PathBuf>,
    values: Vec<String>,
    /// The values are a blocked tool call's arguments, which Vibe also keeps in
    /// its hashed store.
    blocked_call: bool,
}

/// The events whose values the helper knows where to find, on the systems it
/// writes on.
fn supports(agent: Agent, event_type: EventType) -> bool {
    cfg!(any(unix, windows))
        && match agent {
            Agent::Claude
            | Agent::Codex
            | Agent::Copilot
            | Agent::Junie
            | Agent::Kiro
            | Agent::VsCode => true,
            Agent::Vibe => match event_type {
                // A withheld output.
                EventType::PostToolUse => true,
                // A blocked call's arguments, in a store only Vibe's `flock`
                // lease lets the helper rewrite.
                EventType::PreToolUse => cfg!(unix),
                _ => false,
            },
            _ => false,
        }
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
    let first = payloads.first()?;
    let agent = first.agent;
    if !supports(agent, first.event_type) {
        return None;
    }
    // Payloads the hook derives from the event (a mentioned file, a `cat`) carry
    // no raw event, so take the one that does.
    let root = session_root(agent);
    let (raw, transcript_path) = payloads.iter().find_map(|payload| {
        let path = session_paths::transcript_path(agent, &payload.raw, root.as_deref())?;
        Some((&payload.raw, path))
    })?;
    let session_id = non_empty_str(raw, "/session_id").unwrap_or("");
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
        blocked_call: first.event_type == EventType::PreToolUse,
    };
    if !session_paths::redactable(agent, &job.transcript_path, &job.session_id) {
        return None;
    }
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
    if agent == Agent::Vibe
        && !vibe_session::redactable(&job.transcript_path, &session_root(agent)?)
    {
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
    let root = match agent {
        Agent::VsCode => session_paths::vscode_root(&job.transcript_path),
        _ => session_root(agent),
    };
    let Some(root) = root else {
        return;
    };
    #[cfg(unix)]
    let codex_home = (agent == Agent::Codex)
        .then(super::codex_sqlite::home)
        .flatten();
    #[cfg(not(unix))]
    let codex_home = None::<PathBuf>;
    match agent {
        Agent::Vibe if job.blocked_call => vibe_store::redact(
            &job.transcript_path,
            &root,
            &needles(&job.values),
            &vibe_session::WAIT,
        ),
        Agent::Vibe => vibe_session::redact(
            &job.transcript_path,
            &root,
            &needles(&job.values),
            &vibe_session::WAIT,
        ),
        _ => redact_under(agent, job, &root, codex_home.as_deref(), watch),
    }
}

/// `codex_home` holds Codex's databases, whose copies of the thread are
/// redacted along with its rollout.
fn redact_under(agent: Agent, job: &Job, root: &Path, codex_home: Option<&Path>, watch: &Watch) {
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
    let whole_files = session_copies::whole_files(agent, &job.transcript_path);
    let logs_since = std::time::SystemTime::now()
        .checked_sub(junie_logs::RECENT)
        .unwrap_or(std::time::UNIX_EPOCH);
    let redact_copies = || {
        redact_whole_files(&whole_files, root, &needles);
        if agent == Agent::Junie {
            junie_logs::redact(root, &needles, logs_since);
        }
    };
    redact_copies();
    std::thread::scope(|scope| {
        let needles = &needles;
        if let Some(path) = &job.subagent_transcript_path {
            scope.spawn(move || {
                if let Some(file) = open_session_file(path, root, watch, start) {
                    watch_file(&file, needles, watch, start, &mut || {});
                }
            });
        }
        if let Some(file) = open_session_file(&job.transcript_path, root, watch, start) {
            watch_file(&file, needles, watch, start, &mut after_pass);
        }
    });
    // Codex copies a flushed line a moment after writing it.
    #[cfg(unix)]
    if let Some(mut thread) = codex {
        thread.redact(&needles);
        thread.finish();
    }
    // Again once the watch ends, in case the agent wrote them meanwhile.
    redact_copies();
}

/// `open_inside`, tried again at each poll of the watch while the agent holds
/// the file without write sharing (Windows), or has not created it yet: Copilot
/// CLI creates the log of a new session after the hook on its first prompt.
fn open_session_file(path: &Path, root: &Path, watch: &Watch, start: Instant) -> Option<File> {
    loop {
        match open_inside(path, root) {
            Err(err) if is_sharing_violation(&err) && start.elapsed() < watch.total => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound && start.elapsed() < watch.idle => {}
            result => return result.ok(),
        }
        std::thread::sleep(watch.poll);
    }
}

fn redact_whole_files(paths: &[PathBuf], root: &Path, needles: &[String]) {
    let read = |mut file: &File| -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    for path in paths {
        let Ok(file) = open_inside(path, root) else {
            continue;
        };
        let Ok(original) = read(&file) else {
            continue;
        };
        if let Some(redacted) = redact_line(&original, needles, Format::Yaml)
            && read(&file).is_ok_and(|now| now == original)
        {
            let _ = write_changes(&file, 0, &original, redacted.as_bytes());
        }
    }
}

/// The folder an agent keeps its sessions in; the helper writes nowhere else,
/// except in Junie's logs folder beside it.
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
        Agent::Vibe => Some(vibe::config_folder()?.join("logs/session/unified")),
        Agent::Copilot => Some(config_dir("COPILOT_HOME", ".copilot")?.join("session-state")),
        Agent::Junie => Some(config_dir("JUNIE_HOME", ".junie")?.join("sessions")),
        Agent::Kiro => Some(config_dir("KIRO_HOME", ".kiro")?.join("sessions")),
        _ => None,
    }
}

/// Whether the transcript is the event's session file. Codex names a rollout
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
        Agent::Copilot | Agent::Junie | Agent::Kiro | Agent::VsCode => {
            session_paths::is_session_file(agent, &job.transcript_path, &job.session_id)
        }
        _ => true,
    }
}

/// `path` opened for reading and writing, if it is a regular file, not a
/// symlink, under `root`.
pub(super) fn open_inside(path: &Path, root: &Path) -> io::Result<File> {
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
/// tool input kept as a JSON string inside a JSON record), YAML-quoted, and as
/// a YAML block scalar indents each line after the first. Longest first, so a
/// whole escaped value goes before the raw value it contains.
pub(super) fn needles(values: &[String]) -> Vec<String> {
    let mut needles: Vec<String> = values
        .iter()
        .flat_map(|value| {
            let once = json_escaped(value);
            let twice = json_escaped(&once);
            // As a single-quoted YAML scalar writes it.
            let yaml = value.replace('\'', "''");
            // As a YAML block scalar indents each line after the first, but
            // writes an empty line empty.
            let block = value
                .split('\n')
                .enumerate()
                .map(|(index, line)| match line {
                    "" => String::new(),
                    line if index == 0 => line.to_string(),
                    line => format!("  {line}"),
                })
                .collect::<Vec<_>>()
                .join("\n");
            [value.clone(), once, twice, yaml, block]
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
    /// Like `Text`, and redacted only if it still parses as YAML afterwards.
    Yaml,
    /// Text the agent appends to: read up to its last newline, since the line
    /// after it may still be written, and redacted as one piece.
    Log,
}

/// Redacts every complete line written since the last pass, and runs
/// `after_pass` after each, until the file stops growing or the watch ends.
fn watch_file(
    file: &File,
    needles: &[String],
    watch: &Watch,
    start: Instant,
    after_pass: &mut dyn FnMut(),
) {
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
pub(super) fn redact_range(
    file: &File,
    offset: u64,
    needles: &[String],
    format: Format,
) -> io::Result<u64> {
    let mut bytes = Vec::new();
    let mut reader = file;
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_to_end(&mut bytes)?;
    let complete = match format {
        Format::JsonLines | Format::Log => {
            bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1)
        }
        Format::Text | Format::Yaml => bytes.len(),
    };
    let pieces: Vec<&[u8]> = match format {
        Format::JsonLines => bytes[..complete].split_inclusive(|&b| b == b'\n').collect(),
        Format::Text | Format::Yaml | Format::Log => vec![&bytes[..complete]],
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
    // YAML keeps the newlines and indentation of a block scalar.
    let keep_whitespace = format == Format::Yaml;
    let masked = |mask: char| {
        needles.iter().fold(text.to_string(), |text, needle| {
            // The mask is built only for a needle the line holds: most hold none.
            if text.contains(needle.as_str()) {
                text.replace(needle.as_str(), &mask_of(needle, mask, keep_whitespace))
            } else {
                text
            }
        })
    };
    let redacted = masked('*');
    if redacted == text {
        return None;
    }
    match format {
        Format::JsonLines => serde_json::from_str::<serde::de::IgnoredAny>(&redacted)
            .is_ok()
            .then_some(redacted),
        // A plain YAML scalar cannot start with `*`, which reads as an alias.
        Format::Yaml => [redacted, masked('x')]
            .into_iter()
            .find(|text| session_copies::still_valid(text)),
        Format::Text | Format::Log => Some(redacted),
    }
}

/// `needle` with each character replaced by as many `mask` bytes as it takes.
fn mask_of(needle: &str, mask: char, keep_whitespace: bool) -> String {
    needle
        .chars()
        .map(|c| match c {
            c if keep_whitespace && c.is_whitespace() => c.to_string(),
            c => mask.to_string().repeat(c.len_utf8()),
        })
        .collect()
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
            subagent_transcript_path: None,
            session_id: session_id.into(),
            extra_files: Vec::new(),
            values: values.iter().map(|v| v.to_string()).collect(),
            blocked_call: false,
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

    /// GIVEN a Vibe event
    /// WHEN the hook decides whether to start the helper
    /// THEN it does for a withheld output, for a blocked call where it can
    /// take Vibe's lease, and not for a prompt.
    #[test]
    fn vibe_tool_events_are_supported() {
        assert_eq!(supports(Agent::Vibe, EventType::PreToolUse), cfg!(unix));
        assert!(supports(Agent::Vibe, EventType::PostToolUse));
        assert!(!supports(Agent::Vibe, EventType::UserPrompt));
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
        assert!(super::job(&[payload(Agent::Cursor, raw.clone())], &secrets).is_none());
        // Vibe: none for a path that holds no Vibe store, on either event.
        assert!(super::job(&[payload(Agent::Vibe, raw.clone())], &secrets).is_none());
        let mut pre_tool = payload(Agent::Vibe, raw);
        pre_tool.event_type = EventType::PreToolUse;
        assert!(super::job(&[pre_tool], &secrets).is_none());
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

    /// GIVEN a Junie session whose log and Junie's own log hold the value
    /// WHEN the helper runs
    /// THEN both become stars of the same length.
    #[test]
    fn redacts_junie_logs_with_the_session() {
        let home = tempfile::tempdir().expect("tempdir");
        let sessions = home.path().join("sessions");
        let session = sessions.join("s1/events.jsonl");
        let log = home
            .path()
            .join("logs/log-2026-12-21_104536-pid-3019467.log");
        fs::create_dir_all(session.parent().expect("parent")).expect("mkdir");
        fs::create_dir_all(log.parent().expect("parent")).expect("mkdir");
        let events = format!("{}\n", json!({"type": "tool.result", "output": VALUE}));
        let logged = format!("INFO responses - DB_PASSWORD={VALUE}\n");
        fs::write(&session, &events).expect("write");
        fs::write(&log, &logged).expect("write");

        let mut job = job_for(&session, "s1", &[VALUE]);
        job.agent = Agent::Junie.name().into();
        redact_under(Agent::Junie, &job, &sessions, None, &QUICK);

        for (path, original) in [(&session, &events), (&log, &logged)] {
            let redacted = fs::read_to_string(path).expect("read");
            assert_eq!(redacted.len(), original.len());
            assert!(!redacted.contains("FakeValue"), "{redacted}");
        }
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
        redact_under(agent, &job, &root, None, &QUICK);
        assert_eq!(fs::read_to_string(&path).expect("read"), content);
        assert_eq!(fs::read_to_string(&outside).expect("read"), content);
    }

    /// GIVEN a Copilot CLI, Junie, Kiro (v3 or v2) or VS Code event whose session
    /// file, at that path under the agent's sessions folder, holds the value
    /// WHEN the hook builds the job and the helper runs it
    /// THEN the file becomes stars of the same length and another session's
    /// file is left alone; no job is built while the session folder is missing.
    #[parameterized(
        copilot = { Agent::Copilot, "s1/events.jsonl", "s2/events.jsonl" },
        junie = { Agent::Junie, "s1/events.jsonl", "s2/events.jsonl" },
        kiro_v3 = { Agent::Kiro, "e9671acd244849c5/s1/messages.jsonl", "e9671acd244849c5/s2/messages.jsonl" },
        kiro_v2 = { Agent::Kiro, "cli/s1.jsonl", "cli/s2.jsonl" },
        vscode = { Agent::VsCode, "", "" },
    )]
    fn redacts_the_session_file_the_event_names(agent: Agent, file: &str, other_file: &str) {
        let _guard = crate::utils::test_utils::exclusive();
        let base = tempfile::tempdir().expect("tempdir");
        let saved: Vec<_> = ["COPILOT_HOME", "JUNIE_HOME", "KIRO_HOME"]
            .map(|name| (name, std::env::var_os(name)))
            .into();
        // SAFETY: `exclusive()` serializes the tests that touch the environment.
        unsafe {
            std::env::set_var("COPILOT_HOME", base.path().join("copilot"));
            std::env::set_var("JUNIE_HOME", base.path().join("junie"));
            std::env::set_var("KIRO_HOME", base.path().join("kiro"));
        }
        let (path, other, raw) = match agent {
            Agent::VsCode => {
                let folder = base
                    .path()
                    .join("User/workspaceStorage/h/GitHub.copilot-chat/transcripts");
                let path = folder.join("s1.jsonl");
                let raw = json!({"session_id": "s1", "transcript_path": path});
                (path, folder.join("s2.jsonl"), raw)
            }
            _ => {
                let root = session_root(agent).expect("root");
                (
                    root.join(file),
                    root.join(other_file),
                    json!({"session_id": "s1"}),
                )
            }
        };
        let secrets = [secret(&[("apikey", VALUE)])];
        let missing = super::job(&[payload(agent, raw.clone())], &secrets);

        let content = format!("{}\n", json!({"type": "tool.result", "output": VALUE}));
        for file in [&path, &other] {
            fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
            fs::write(file, &content).expect("write");
        }
        let bytes = super::job(&[payload(agent, raw)], &secrets);
        if let Some(bytes) = &bytes {
            redact_job(&serde_json::from_slice(bytes).expect("job json"), &QUICK);
        }
        unsafe {
            for (name, value) in saved {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }

        assert!(missing.is_none());
        assert!(bytes.is_some());
        let redacted = fs::read_to_string(&path).expect("read");
        assert_eq!(redacted.len(), content.len());
        assert!(!redacted.contains("FakeValue"), "{redacted}");
        serde_json::from_str::<Value>(redacted.trim_end()).expect("valid JSON");
        assert_eq!(fs::read_to_string(&other).expect("read"), content);
    }

    /// GIVEN a Junie PostToolUse event, with the fields Junie 26.12.2 sends, for a
    /// `cat` whose output holds the value, and the session's events.jsonl holding
    /// that output inside a nested event
    /// WHEN the hook builds the job and the helper runs it
    /// THEN the value is stars on that line, which keeps its length and stays
    /// valid JSON, and the other lines are untouched.
    #[test]
    fn redacts_a_junie_tool_output_line() {
        let _guard = crate::utils::test_utils::exclusive();
        let base = tempfile::tempdir().expect("tempdir");
        let saved = std::env::var_os("JUNIE_HOME");
        // SAFETY: `exclusive()` serializes the tests that touch the environment.
        unsafe { std::env::set_var("JUNIE_HOME", base.path()) };
        let output = format!("API_KEY={VALUE}\nREGION=eu\n");
        let event = json!({
            "hook_event_name": "PostToolUse",
            "cwd": "/p",
            "session_id": "session-1",
            "project_path": "/p",
            "tool_name": "Bash",
            "tool_input": {"command": "cat .env"},
            "tool_response": {
                "output": output, "exit_code": 0, "stdout": output,
                "stderr": "", "interrupted": false, "isImage": false,
            },
            "tool_use_id": "call-1",
            "duration_ms": 12,
        });
        let payloads =
            crate::subcommands::secret::scan::ai_hook::payload::parse(&event.to_string())
                .expect("parses");
        let path = base.path().join("sessions/session-1/events.jsonl");
        let before = json!({"kind": "prompt", "event": {"prompt": "show .env"}});
        let tool_line = json!({
            "kind": "tool_result",
            "event": {"result": {"content": output, "exitCode": 0}},
        });
        let content = format!("{before}\n{tool_line}\n");
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(&path, &content).expect("write");

        let bytes = super::job(&payloads, &[secret(&[("apikey", VALUE)])]);
        if let Some(bytes) = &bytes {
            redact_job(&serde_json::from_slice(bytes).expect("job json"), &QUICK);
        }
        // SAFETY: as above.
        unsafe {
            match saved {
                Some(value) => std::env::set_var("JUNIE_HOME", value),
                None => std::env::remove_var("JUNIE_HOME"),
            }
        }

        assert_eq!(payloads[0].agent, Agent::Junie);
        assert_eq!(payloads[0].event_type, EventType::PostToolUse);
        assert!(bytes.is_some());
        let redacted = fs::read_to_string(&path).expect("read");
        assert_eq!(redacted.len(), content.len());
        let lines: Vec<&str> = redacted.lines().collect();
        assert_eq!(lines[0], before.to_string());
        assert!(!lines[1].contains("FakeValue"), "{redacted}");
        assert!(lines[1].contains("REGION=eu"), "{redacted}");
        serde_json::from_str::<Value>(lines[1]).expect("valid JSON");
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
            None,
            &QUICK,
        );
        release.join().expect("release");
        assert!(
            !fs::read_to_string(&session)
                .expect("read")
                .contains("FakeValue")
        );
    }

    /// GIVEN a new Copilot CLI session whose first prompt holds the value: its
    /// folder and `workspace.yaml` exist, its log is created after the hook
    /// WHEN the hook builds the job and the helper runs it
    /// THEN the log, once written, and the name in `workspace.yaml` become stars
    /// of the same length, and `workspace.yaml` still parses.
    #[test]
    fn redacts_a_copilot_session_created_after_the_hook() {
        let _guard = crate::utils::test_utils::exclusive();
        let base = tempfile::tempdir().expect("tempdir");
        let saved = std::env::var_os("COPILOT_HOME");
        // SAFETY: `exclusive()` serializes the tests that touch the environment.
        unsafe { std::env::set_var("COPILOT_HOME", base.path()) };
        let session = base.path().join("session-state/s1");
        fs::create_dir_all(&session).expect("mkdir");
        let workspace = format!("id: s1\nname: 'my key is {VALUE} ok'\nuser_named: false\n");
        fs::write(session.join("workspace.yaml"), &workspace).expect("write");
        let log = format!("{}\n", json!({"type": "hook.start", "prompt": VALUE}));

        let secrets = [secret(&[("apikey", VALUE)])];
        let bytes = super::job(
            &[payload(Agent::Copilot, json!({"session_id": "s1"}))],
            &secrets,
        );
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                fs::write(session.join("events.jsonl"), &log).expect("write");
            });
            if let Some(bytes) = &bytes {
                redact_job(&serde_json::from_slice(bytes).expect("job json"), &QUICK);
            }
        });
        unsafe {
            match saved {
                Some(value) => std::env::set_var("COPILOT_HOME", value),
                None => std::env::remove_var("COPILOT_HOME"),
            }
        }

        assert!(bytes.is_some());
        let redacted_log = fs::read_to_string(session.join("events.jsonl")).expect("read");
        assert_eq!(redacted_log.len(), log.len());
        assert!(!redacted_log.contains("FakeValue"), "{redacted_log}");
        let redacted = fs::read_to_string(session.join("workspace.yaml")).expect("read");
        assert_eq!(redacted.len(), workspace.len());
        assert!(!redacted.contains("FakeValue"), "{redacted}");
        assert!(session_copies::still_valid(&redacted));
    }

    /// GIVEN a `workspace.yaml` name holding the value, plain or single-quoted
    /// WHEN the helper redacts it
    /// THEN the value is masked and the file still parses: with `x` where stars
    /// would start a plain name and read as an alias.
    #[parameterized(
        plain_start = { "id: s1\nname: {v} is my key\n", "ghp_", "id: s1\nname: xxxx" },
        quoted = { "id: s1\nname: 'pass {q} here'\n", "it''s", "id: s1\nname: 'pass ****" },
    )]
    fn masks_the_value_in_a_yaml_copy(template: &str, gone: &str, starts: &str) {
        let value = VALUE.replace('"', "");
        let quoted_value = format!("it's_{value}");
        let root = tempfile::tempdir().expect("tempdir");
        let path = root.path().join("workspace.yaml");
        let content = template
            .replace("{v}", &value)
            .replace("{q}", &quoted_value.replace('\'', "''"));
        fs::write(&path, &content).expect("write");

        redact_whole_files(
            std::slice::from_ref(&path),
            root.path(),
            &needles(&[value, quoted_value]),
        );

        let redacted = fs::read_to_string(&path).expect("read");
        assert_eq!(redacted.len(), content.len());
        assert!(!redacted.contains(gone), "{redacted}");
        assert!(redacted.starts_with(starts), "{redacted}");
        assert!(session_copies::still_valid(&redacted), "{redacted}");
    }

    /// GIVEN a `workspace.yaml` whose name holds a multi-line value, written as a
    /// `|-` block scalar with each line indented
    /// WHEN the helper redacts it
    /// THEN every line of the value is masked, and the newlines, the
    /// indentation and valid YAML are kept.
    #[test]
    fn masks_a_multi_line_value_in_a_yaml_block() {
        let key = "-----BEGIN FAKE KEY-----\nMIIEfakefakefake\n-----END FAKE KEY-----";
        let root = tempfile::tempdir().expect("tempdir");
        let path = root.path().join("workspace.yaml");
        let content = format!(
            "id: s1\nname: |-\n  my key:\n  {}\nuser_named: false\n",
            key.replace('\n', "\n  ")
        );
        fs::write(&path, &content).expect("write");

        redact_whole_files(
            std::slice::from_ref(&path),
            root.path(),
            &needles(&[key.into()]),
        );

        let redacted = fs::read_to_string(&path).expect("read");
        assert_eq!(
            redacted,
            "id: s1\nname: |-\n  my key:\n  ********** **** ********\n  \
             ****************\n  ******** **** ********\nuser_named: false\n"
        );
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&redacted).expect("valid YAML");
        assert_eq!(
            yaml["name"].as_str().map(|name| name.lines().count()),
            Some(4)
        );
    }

    /// GIVEN a `workspace.yaml` whose `|-` block name holds PGP armor, whose blank
    /// line after the header a block scalar writes with no indentation
    /// WHEN the helper redacts it
    /// THEN every line of the armor is masked, blank lines kept, and the name
    /// still parses to the same lines.
    #[test]
    fn masks_a_value_with_a_blank_line_in_a_yaml_block() {
        let key = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBFakeFakeFake\n=AbCd\n\
                   -----END PGP PRIVATE KEY BLOCK-----";
        let root = tempfile::tempdir().expect("tempdir");
        let path = root.path().join("workspace.yaml");
        let block: Vec<String> = format!("my key:\n{key}")
            .split('\n')
            .map(|line| match line {
                "" => String::new(),
                line => format!("  {line}"),
            })
            .collect();
        let content = format!(
            "id: s1\nname: |-\n{}\nuser_named: false\n",
            block.join("\n")
        );
        let name = |text: &str| {
            let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).expect("valid YAML");
            yaml["name"].as_str().map(str::to_string)
        };
        assert_eq!(name(&content), Some(format!("my key:\n{key}")));
        fs::write(&path, &content).expect("write");

        redact_whole_files(
            std::slice::from_ref(&path),
            root.path(),
            &needles(&[key.into()]),
        );

        let redacted = fs::read_to_string(&path).expect("read");
        assert_eq!(redacted.len(), content.len());
        assert_eq!(
            name(&redacted),
            Some(format!("my key:\n{}", mask_of(key, '*', true)))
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
    #[cfg(unix)]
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
                let job_out = PathBuf::from(std::env::var_os(JOB_OUT).expect("job out"));
                fs::write(&job_out, job).expect("write");
                // Leave once the test drops its tempdir: Windows cannot delete
                // the test binary while this copy of it runs.
                let deadline = Instant::now() + HELPER_LIFETIME;
                while job_out.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(20));
                }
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
