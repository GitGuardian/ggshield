//! `ai discover --activity`: the raw records of the transcripts and databases of
//! the agents, sent to GitGuardian in batches. GitGuardian scans each record and
//! removes the secrets it finds before storing it.

use std::fs::read;
use std::mem::take;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use gg_fs::paths::project_relative;
use gitguardian_api::api::v1::agent_activity::SendAgentActivity;
use gitguardian_api::models::agent_activity::AgentActivityRecord;
use gitguardian_api::models::ai_discovery::UserInfo;
use gitguardian_client::ureq::Client;
use regex::{Captures, Regex};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use serde_json::{Map, Number, Value};
use tracing::warn;

use crate::ai_agent::Agent;
use crate::ai_discovery::configuration::{Order, for_each_line, matching_files};
use crate::ai_discovery::cursor::state_database;
use crate::ai_discovery::python_text::python_str;

/// The most records sent in one request.
const BATCH_SIZE: usize = 5000;

/// The size of the content of a batch, in bytes, at which it is sent.
const MAX_BATCH_BYTES: usize = 5 * 1024 * 1024;

/// The most bytes of the content of one record. Longer content is cut there and
/// marked with `TRUNCATED_MARKER`.
const MAX_CONTENT_BYTES: usize = 256 * 1024;
const TRUNCATED_MARKER: &str = "…[ggshield: truncated]";

/// The shortest base64 text value that is replaced with a placeholder. Such a
/// value is binary data, such as an image, whose scan only costs time.
const MIN_BASE64_ELIDE_CHARS: usize = 4096;

/// What the activity collection sent. Its JSON form is the `agent_activity`
/// of the `--json` output.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AgentActivityReport {
    /// The records read.
    pub parsed: u64,
    /// The records that GitGuardian stored.
    pub ingested: u64,
    /// The records that GitGuardian could not scan, and did not store.
    pub dropped: u64,
    /// The batches that GitGuardian did not accept.
    pub failed_batches: u64,
}

/// One source of records of an agent: files of one kind, and how to read them.
struct Source {
    /// The identifier of the source that GitGuardian receives.
    kind: &'static str,
    /// The files to read, sorted.
    files: Vec<PathBuf>,
    reader: Reader,
}

/// How the records of a file are read.
enum Reader {
    /// Each non-blank line of the file is a record.
    JsonLines,
    /// The whole file is one record.
    Json,
    /// Each row of `query` is a record, as a JSON object, identified by the
    /// value of its column `key`. Only `columns` are kept, when given.
    Sqlite {
        query: &'static str,
        key: &'static str,
        columns: Option<&'static [&'static str]>,
    },
}

/// What the collection does after a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterFile {
    /// It reads the next file.
    ReadNextFile,
    /// It skips the remaining sources of the agent. Python stops there because
    /// it cannot write a row with bytes as JSON.
    SkipAgent,
}

/// A column of a row of a SQLite query.
struct Column {
    name: String,
    /// The JSON value of the column, `None` for bytes.
    value: Option<Value>,
}

/// One record read from a source.
struct Record {
    content: String,
    offset: String,
}

/// Reads the records of every agent and sends them in batches of `BATCH_SIZE`
/// records or `MAX_BATCH_BYTES` of content. A batch that fails is counted, and
/// the collection goes on.
pub fn collect(client: &Client, home: &Path, user: &UserInfo) -> AgentActivityReport {
    let mut collection = Collection {
        client,
        user,
        batch: Batch::default(),
        report: AgentActivityReport::default(),
    };
    'collecting: for agent in Agent::ALL {
        let root = agent.config_folder(home);
        for source in sources(agent, home) {
            for path in &source.files {
                let source_path = project_relative(path, &root);
                let next = read_records(&source.reader, path, &mut |record| {
                    collection.add(event(agent, source.kind, &source_path, record));
                });
                if next == AfterFile::SkipAgent {
                    continue 'collecting;
                }
            }
        }
    }
    collection.finish()
}

/// The collection in progress: the batch being filled, and what the batches
/// sent so far gave.
struct Collection<'run> {
    client: &'run Client,
    user: &'run UserInfo,
    batch: Batch,
    report: AgentActivityReport,
}

impl Collection<'_> {
    /// Adds `event` to the batch, and sends the batch once it is full.
    fn add(&mut self, event: AgentActivityRecord) {
        self.batch.add(event);
        self.report.parsed += 1;
        if self.batch.is_full() {
            self.report
                .send(self.client, self.batch.take_events(), self.user);
        }
    }

    /// Sends the last batch, and returns what the collection sent.
    fn finish(mut self) -> AgentActivityReport {
        self.report
            .send(self.client, self.batch.take_events(), self.user);
        self.report
    }
}

/// The events of the next request, with the size of their content in bytes.
#[derive(Default)]
struct Batch {
    events: Vec<AgentActivityRecord>,
    bytes: usize,
}

impl Batch {
    fn add(&mut self, event: AgentActivityRecord) {
        self.bytes += event.content.len();
        self.events.push(event);
    }

    fn is_full(&self) -> bool {
        self.events.len() >= BATCH_SIZE || self.bytes >= MAX_BATCH_BYTES
    }

    /// The events of the batch, which is left empty.
    fn take_events(&mut self) -> Vec<AgentActivityRecord> {
        self.bytes = 0;
        take(&mut self.events)
    }
}

impl AgentActivityReport {
    /// Sends `events` on behalf of `user`, and counts what GitGuardian did
    /// with them, or the failed batch.
    fn send(&mut self, client: &Client, events: Vec<AgentActivityRecord>, user: &UserInfo) {
        if events.is_empty() {
            return;
        }
        let count = events.len();
        match client.send(&SendAgentActivity::new(events, user.clone())) {
            Ok(result) => {
                self.ingested += result.ingested;
                self.dropped += result.dropped;
            }
            Err(error) => {
                warn!("agent_activity: batch of {count} events failed: {error}");
                self.failed_batches += 1;
            }
        }
    }
}

/// The event that GitGuardian receives for `record`.
fn event(agent: Agent, kind: &str, source_path: &str, record: Record) -> AgentActivityRecord {
    AgentActivityRecord::new(
        agent.name(),
        kind,
        source_path,
        record.offset,
        cap_content(&elide_base64_blobs(&record.content)),
    )
}

/// The sources of `agent`, in the order in which they are sent. Their files
/// are in the config folder of the agent, except the database of Cursor.
fn sources(agent: Agent, home: &Path) -> Vec<Source> {
    let root = agent.config_folder(home);
    let jsonl = |kind, pattern| Source {
        kind,
        files: matching_files(&root, pattern, Order::Sorted),
        reader: Reader::JsonLines,
    };
    match agent {
        Agent::ClaudeCode => {
            vec![
                jsonl("5_session_transcript", "projects/*/*.jsonl"),
                Source {
                    kind: "72_subagent_meta",
                    files: matching_files(
                        &root,
                        "projects/*/*/subagents/*.meta.json",
                        Order::Sorted,
                    ),
                    reader: Reader::Json,
                },
                jsonl("75_subagent_transcript", "projects/*/*/subagents/*.jsonl"),
            ]
        }
        Agent::Codex => {
            vec![
                Source {
                    kind: "4_thread_metadata",
                    files: matching_files(&root, "state_*.sqlite", Order::Sorted),
                    // All columns: naming them fails on a database that lacks
                    // one of them, as older versions of Codex do.
                    reader: Reader::Sqlite {
                        query: "SELECT * FROM threads",
                        key: "id",
                        columns: Some(&["id", "title", "name", "updated_at"]),
                    },
                },
                jsonl("5_session_rollout", "sessions/*/*/*/rollout-*.jsonl"),
            ]
        }
        Agent::Copilot => vec![jsonl("5_session_events", "session-state/*/events.jsonl")],
        Agent::Cursor => {
            let database = state_database(home);
            let files = if database.is_file() {
                vec![database]
            } else {
                Vec::new()
            };
            vec![
                // The composer data goes first: GitGuardian names the chats of
                // the bubbles with it. Its fields that grow with the chat are
                // removed, so that the record stays under the size limit.
                Source {
                    kind: "5_composer_data",
                    files: files.clone(),
                    reader: Reader::Sqlite {
                        query: "SELECT key, CASE WHEN json_valid(value) THEN json_remove(value, \
                                '$.fullConversationHeadersOnly', '$.conversationState', \
                                '$.originalFileStates') ELSE value END AS value \
                                FROM cursorDiskKV WHERE key LIKE 'composerData:%'",
                        key: "key",
                        columns: None,
                    },
                },
                Source {
                    kind: "6_composer_bubble",
                    files,
                    reader: Reader::Sqlite {
                        query: "SELECT key, value FROM cursorDiskKV WHERE key LIKE 'bubbleId:%'",
                        key: "key",
                        columns: None,
                    },
                },
            ]
        }
        Agent::Junie => vec![jsonl("5_session_events", "sessions/*/events.jsonl")],
        Agent::Kiro => vec![jsonl(
            "5_session_transcript",
            "sessions/*/sess_*/messages.jsonl",
        )],
        Agent::Vscode => {
            vec![
                jsonl("5_chat_session", "workspaceStorage/*/chatSessions/*.jsonl"),
                jsonl(
                    "6_transcript",
                    "workspaceStorage/*/GitHub.copilot-chat/transcripts/*.jsonl",
                ),
            ]
        }
        Agent::Grok | Agent::Vibe => Vec::new(),
    }
}

/// Calls `emit` with each record of the file at `path`, as it is read, and
/// returns what to do next. A file that cannot be read has no record.
fn read_records(reader: &Reader, path: &Path, emit: &mut dyn FnMut(Record)) -> AfterFile {
    match reader {
        Reader::JsonLines => {
            // A lone `\r` ends a line too, as in Python.
            let mut index = 0;
            let _ = for_each_line(path, |line| {
                for line in String::from_utf8_lossy(line).split('\r') {
                    if line.trim().is_empty() {
                        continue;
                    }
                    emit(Record {
                        content: line.to_owned(),
                        offset: format!("{index:07}"),
                    });
                    index += 1;
                }
                ControlFlow::Continue(())
            });
        }
        Reader::Json => {
            if let Some(text) = read_text(path).filter(|text| !text.is_empty()) {
                emit(Record {
                    content: text,
                    offset: format!("{:07}", 0),
                });
            }
        }
        Reader::Sqlite {
            query,
            key,
            columns,
        } => return sqlite_records(path, query, key, *columns, emit),
    }
    AfterFile::ReadNextFile
}

/// Calls `emit` with each row of `query` as a record, a JSON object of the row,
/// as it is read. The rows read before an error are sent. A row with bytes in a
/// kept column ends the records, and the collection of the agent.
fn sqlite_records(
    path: &Path,
    query: &str,
    key: &str,
    columns: Option<&[&str]>,
    emit: &mut dyn FnMut(Record),
) -> AfterFile {
    let mut next = AfterFile::ReadNextFile;
    let result = for_each_row(path, query, |row| match row_record(row, key, columns) {
        Some(record) => {
            emit(record);
            ControlFlow::Continue(())
        }
        None => {
            warn!(
                "agent_activity: a row of {} holds bytes, which JSON cannot hold",
                path.display()
            );
            next = AfterFile::SkipAgent;
            ControlFlow::Break(())
        }
    });
    if let Err(error) = result {
        warn!("agent_activity: cannot read {}: {error}", path.display());
    }
    next
}

/// The record of `row`: a JSON object of its `columns`, or of all its columns
/// when none are given, identified by the value of its column `key`. A row with
/// bytes in a kept column has none.
fn row_record(row: Vec<Column>, key: &str, columns: Option<&[&str]>) -> Option<Record> {
    let row: Vec<Column> = match columns {
        Some(columns) => columns
            .iter()
            .map(|column| Column {
                name: (*column).to_owned(),
                value: row
                    .iter()
                    .find(|kept| kept.name == *column)
                    .map_or(Some(Value::Null), |kept| kept.value.clone()),
            })
            .collect(),
        None => row,
    };
    let object: Map<String, Value> = row
        .into_iter()
        .map(|column| column.value.map(|value| (column.name, value)))
        .collect::<Option<_>>()?;
    Some(Record {
        offset: python_str(object.get(key).unwrap_or(&Value::Null)),
        content: Value::Object(object).to_string(),
    })
}

/// The text of the file at `path`, with each invalid UTF-8 sequence replaced
/// and each line break written as `\n`.
fn read_text(path: &Path) -> Option<String> {
    let bytes = read(path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    Some(text.replace("\r\n", "\n").replace('\r', "\n"))
}

/// Calls `f` with each row of `query` in the SQLite database at `path`, as its
/// columns and their JSON values, until `f` breaks. Only one row is in memory
/// at a time. The database is opened read-only and immutable: the editors keep
/// it open while they run, which a plain read-only connection fails on.
fn for_each_row(
    path: &Path,
    query: &str,
    mut f: impl FnMut(Vec<Column>) -> ControlFlow<()>,
) -> rusqlite::Result<()> {
    let connection = Connection::open_with_flags(
        sqlite_uri(path),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let mut statement = connection.prepare(query)?;
    let names: Vec<String> = statement.column_names().map(str::to_owned).collect();
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let mut values = Vec::new();
        for (index, name) in names.iter().enumerate() {
            values.push(Column {
                name: name.clone(),
                value: json_value(row.get_ref(index)?),
            });
        }
        if f(values).is_break() {
            break;
        }
    }
    Ok(())
}

/// The URI that opens the database at `path` read-only and immutable. The path
/// is not escaped, as in Python, so a path with `%`, `?` or `#` is not read as
/// written.
fn sqlite_uri(path: &Path) -> String {
    let path = path.to_string_lossy().replace('\\', "/");
    format!("file:{path}?mode=ro&immutable=1")
}

/// A SQLite value as JSON. Bytes have no JSON value.
fn json_value(value: ValueRef) -> Option<Value> {
    match value {
        ValueRef::Null => Some(Value::Null),
        ValueRef::Integer(integer) => Some(Value::from(integer)),
        ValueRef::Real(real) => Some(Number::from_f64(real).map_or(Value::Null, Value::Number)),
        ValueRef::Text(bytes) => Some(Value::from(String::from_utf8_lossy(bytes).into_owned())),
        ValueRef::Blob(_) => None,
    }
}

/// A JSON text value of `MIN_BASE64_ELIDE_CHARS` base64 characters or more,
/// padding included, with its quotes.
static BASE64_BLOB: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#""[A-Za-z0-9+/]{{{MIN_BASE64_ELIDE_CHARS},}}={{0,2}}""#
    ))
    .expect("the base64 pattern is valid")
});

/// `content` with each JSON text value of `MIN_BASE64_ELIDE_CHARS` base64
/// characters or more replaced with `"<ggshield: N bytes base64 elided>"`.
fn elide_base64_blobs(content: &str) -> String {
    BASE64_BLOB
        .replace_all(content, |blob: &Captures| {
            format!("\"<ggshield: {} bytes base64 elided>\"", blob[0].len() - 2)
        })
        .into_owned()
}

/// `content` cut to `MAX_CONTENT_BYTES` bytes of UTF-8, at a character
/// boundary, and marked with `TRUNCATED_MARKER` when cut.
fn cap_content(content: &str) -> String {
    if content.len() <= MAX_CONTENT_BYTES {
        return content.to_owned();
    }
    let mut end = MAX_CONTENT_BYTES;
    while !content.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}{TRUNCATED_MARKER}",
        content.get(..end).unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GIVEN a record with a long base64 value, a short one, and a long value
    /// with other characters
    /// WHEN base64 values are elided
    /// THEN only the long base64 value is replaced, with its length.
    #[test]
    fn elides_long_base64_values() {
        let blob = format!("{}==", "A".repeat(MIN_BASE64_ELIDE_CHARS));
        let text = "a b".repeat(MIN_BASE64_ELIDE_CHARS);
        let content = format!(r#"{{"data":"{blob}","short":"QUJD","text":"{text}"}}"#);

        let elided = elide_base64_blobs(&content);

        assert_eq!(
            elided,
            format!(
                r#"{{"data":"<ggshield: {} bytes base64 elided>","short":"QUJD","text":"{text}"}}"#,
                MIN_BASE64_ELIDE_CHARS + 2
            )
        );
    }

    /// GIVEN content longer than the limit, ending in a multi-byte character
    /// at the limit
    /// WHEN it is capped
    /// THEN it is cut before that character and marked.
    #[test]
    fn caps_long_content_at_a_character_boundary() {
        let content = format!("{}é", "a".repeat(MAX_CONTENT_BYTES - 1));

        let capped = cap_content(&content);

        assert_eq!(
            capped,
            format!("{}{TRUNCATED_MARKER}", "a".repeat(MAX_CONTENT_BYTES - 1))
        );
    }
}
