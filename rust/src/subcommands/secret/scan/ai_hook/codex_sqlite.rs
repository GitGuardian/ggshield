//! Removes the secrets the hook found from Codex's SQLite copies of a thread.
//!
//! Codex copies each rollout line it flushes into `thread_history_1.sqlite`,
//! and keeps the thread's title and first message in `state_5.sqlite` and its
//! log lines in `logs_2.sqlite`. Redacting the rollout does not reach those
//! copies, so the helper rewrites them too, in place and with as many `*`
//! bytes. Codex may hold the databases open: SQLite's locks order the writes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};

use super::session_redact::{Format, redact_line};

/// Codex waits as long for a lock, so neither side gives up first.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const CHECKPOINT_ATTEMPTS: usize = 3;

/// `VACUUM` holds Codex's writes for about 10 ms per MB: past this size it
/// could outlast Codex's `BUSY_TIMEOUT`.
const VACUUM_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// A text column of one thread's rows.
struct Column {
    database: &'static str,
    table: &'static str,
    column: &'static str,
    thread_column: &'static str,
    format: Format,
}

const COLUMNS: &[Column] = &[
    Column {
        database: "thread_history_1.sqlite",
        table: "thread_items",
        column: "item_json",
        thread_column: "thread_id",
        format: Format::JsonLines,
    },
    Column {
        database: "thread_history_1.sqlite",
        table: "thread_realtime_items",
        column: "item_json",
        thread_column: "thread_id",
        format: Format::JsonLines,
    },
    Column {
        database: "state_5.sqlite",
        table: "threads",
        column: "title",
        thread_column: "id",
        format: Format::Text,
    },
    Column {
        database: "state_5.sqlite",
        table: "threads",
        column: "first_user_message",
        thread_column: "id",
        format: Format::Text,
    },
    Column {
        database: "state_5.sqlite",
        table: "threads",
        column: "preview",
        thread_column: "id",
        format: Format::Text,
    },
    Column {
        database: "logs_2.sqlite",
        table: "logs",
        column: "feedback_log_body",
        thread_column: "thread_id",
        format: Format::Text,
    },
];

/// The folder of Codex's databases: `CODEX_SQLITE_HOME`, else `CODEX_HOME`.
/// shortcut: `sqlite_home` and `log_dir` in Codex's config.toml are not read,
/// read them if users move the databases that way.
pub(super) fn home() -> Option<PathBuf> {
    ["CODEX_SQLITE_HOME", "CODEX_HOME"]
        .into_iter()
        .find_map(|var| std::env::var_os(var).filter(|dir| !dir.is_empty()))
        .map(PathBuf::from)
        .or_else(|| Some(dirs::home_dir()?.join(".codex")))
}

/// One thread's copies in the databases under `home`.
pub(super) struct Thread<'a> {
    home: &'a Path,
    thread_id: &'a str,
    /// The databases a pass changed, to checkpoint at the end.
    changed: Vec<&'static str>,
}

impl<'a> Thread<'a> {
    pub(super) fn new(home: &'a Path, thread_id: &'a str) -> Self {
        Self {
            home,
            thread_id,
            changed: Vec::new(),
        }
    }

    /// Redacts the needles in every copy of the thread written so far. Best
    /// effort: a missing database, table or column is skipped.
    pub(super) fn redact(&mut self, needles: &[String]) {
        for column in COLUMNS {
            let Some(mut connection) = open(&self.home.join(column.database)) else {
                continue;
            };
            if redact_column(&mut connection, column, self.thread_id, needles).unwrap_or(false)
                && !self.changed.contains(&column.database)
            {
                self.changed.push(column.database);
            }
        }
    }

    /// Clears the old copies left in free space, moves the changed pages into
    /// the database files and empties their WAL, where the replaced rows still are.
    pub(super) fn finish(self) {
        for database in self.changed {
            let path = self.home.join(database);
            let Some(connection) = open(&path) else {
                continue;
            };
            let size = std::fs::metadata(&path).map_or(u64::MAX, |m| m.len());
            compact(&connection, size, VACUUM_MAX_BYTES);
            // Busy while a read of Codex's still uses the WAL; each attempt
            // waits up to `BUSY_TIMEOUT` for it.
            for _ in 0..CHECKPOINT_ATTEMPTS {
                let busy = connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    row.get::<_, i64>(0)
                });
                if !matches!(busy, Ok(1)) {
                    break;
                }
            }
        }
    }
}

/// Codex rewrites its rows without `secure_delete`, so older copies of a value
/// stay in free pages and in the unused space of live pages. `VACUUM` rewrites
/// every page; `incremental_vacuum` drops only the free pages, and does nothing
/// unless `auto_vacuum` is INCREMENTAL, as Codex creates its databases.
/// shortcut: above `vacuum_max` copies inside live pages stay, vacuum while
/// Codex is idle if large databases need them gone.
fn compact(connection: &Connection, size: u64, vacuum_max: u64) {
    if size <= vacuum_max && connection.execute_batch("VACUUM").is_ok() {
        return;
    }
    // It frees one page per step, so it is stepped to the end.
    let _ = connection
        .prepare("PRAGMA incremental_vacuum")
        .map(|mut pragma| pragma.query_map([], |_| Ok(())).map(Iterator::count));
}

/// An existing database, never created, and not a symlink itself.
fn open(path: &Path) -> Option<Connection> {
    // `SQLITE_OPEN_NOFOLLOW` refuses a symlink anywhere in the path, such as
    // macOS's `/var`, so the folder is resolved first.
    let path = path.parent()?.canonicalize().ok()?.join(path.file_name()?);
    let path = path.as_path();
    if !std::fs::symlink_metadata(path).ok()?.file_type().is_file() {
        return None;
    }
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .ok()?;
    connection.busy_timeout(BUSY_TIMEOUT).ok()?;
    // Zeroes what a write frees, instead of leaving the old row in the page.
    connection.pragma_update(None, "secure_delete", true).ok()?;
    Some(connection)
}

/// Returns whether a row changed.
fn redact_column(
    connection: &mut Connection,
    column: &Column,
    thread_id: &str,
    needles: &[String],
) -> rusqlite::Result<bool> {
    // Most passes find nothing: they read without the write lock, so they never
    // hold up Codex's writes.
    if matching_rows(connection, column, thread_id, needles)?.is_empty() {
        return Ok(false);
    }
    // Read again under the write lock, so no commit of Codex's lands between
    // the read and the write.
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut changed = false;
    {
        let Column {
            table,
            column: name,
            ..
        } = column;
        let mut update =
            transaction.prepare(&format!("UPDATE {table} SET {name} = ?1 WHERE rowid = ?2"))?;
        for (rowid, text) in matching_rows(&transaction, column, thread_id, needles)? {
            if let Some(redacted) = redact_line(text.as_bytes(), needles, column.format) {
                update.execute(params![redacted, rowid])?;
                changed = true;
            }
        }
    }
    transaction.commit()?;
    Ok(changed)
}

/// The thread's rows whose column holds a needle, by rowid.
fn matching_rows(
    connection: &Connection,
    column: &Column,
    thread_id: &str,
    needles: &[String],
) -> rusqlite::Result<BTreeMap<i64, String>> {
    let Column {
        table,
        column: name,
        thread_column,
        ..
    } = column;
    let mut select = connection.prepare(&format!(
        "SELECT rowid, {name} FROM {table} WHERE {thread_column} = ?1 AND instr({name}, ?2) > 0"
    ))?;
    let mut rows = BTreeMap::new();
    for needle in needles {
        for row in select.query_map(params![thread_id, needle], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })? {
            let (rowid, text) = row?;
            rows.insert(rowid, text);
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    const VALUE: &str = "ghp_FakeValue0123456789abcdefABCDEF\"q";
    const THREAD: &str = "019b0000-0000-7000-8000-000000000001";

    /// Codex's tables, reduced to the columns the helper reads.
    fn codex_home() -> tempfile::TempDir {
        let home = tempfile::tempdir().expect("tempdir");
        for (database, schema) in [
            (
                "thread_history_1.sqlite",
                "CREATE TABLE thread_items (thread_id TEXT, turn_id TEXT, item_id TEXT, item_json TEXT, PRIMARY KEY (thread_id, turn_id, item_id));",
            ),
            (
                "state_5.sqlite",
                "CREATE TABLE threads (id TEXT PRIMARY KEY, title TEXT, first_user_message TEXT, preview TEXT);",
            ),
            (
                "logs_2.sqlite",
                "CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, feedback_log_body TEXT, thread_id TEXT);",
            ),
        ] {
            let connection = Connection::open(home.path().join(database)).expect("open");
            connection
                .pragma_update(None, "journal_mode", "WAL")
                .expect("wal");
            connection.execute_batch(schema).expect("schema");
        }
        home
    }

    fn needles() -> Vec<String> {
        super::super::session_redact::needles(&[VALUE.to_string()])
    }

    /// GIVEN a thread whose items, title, preview and log lines hold the value,
    /// with Codex's connection to each database still open
    /// WHEN the helper redacts and finishes
    /// THEN every copy is stars of the same length, each item still parses, and
    /// no database file or WAL file holds the value.
    #[test]
    fn redacts_every_copy_and_leaves_no_bytes() {
        let home = codex_home();
        let item = json!({"type": "commandExecution", "command": format!("echo {VALUE}")});
        let prompt = format!("my key {VALUE}");
        let history = Connection::open(home.path().join("thread_history_1.sqlite")).expect("open");
        history
            .execute(
                "INSERT INTO thread_items VALUES (?1, 't', 'i', ?2)",
                params![THREAD, item.to_string()],
            )
            .expect("insert");
        let state = Connection::open(home.path().join("state_5.sqlite")).expect("open");
        state
            .execute(
                "INSERT INTO threads VALUES (?1, ?2, ?2, ?2)",
                params![THREAD, prompt],
            )
            .expect("insert");
        let logs = Connection::open(home.path().join("logs_2.sqlite")).expect("open");
        logs.execute(
            "INSERT INTO logs (feedback_log_body, thread_id) VALUES (?1, ?2)",
            params![prompt, THREAD],
        )
        .expect("insert");

        let mut thread = Thread::new(home.path(), THREAD);
        thread.redact(&needles());
        thread.finish();

        let item_json: String = history
            .query_row("SELECT item_json FROM thread_items", [], |row| row.get(0))
            .expect("item");
        let parsed: serde_json::Value = serde_json::from_str(&item_json).expect("item parses");
        let command = parsed["command"].as_str().expect("command");
        // Stored JSON-escaped, so the stars cover the escaped form.
        let escaped_len = json!(VALUE).to_string().len() - 2;
        assert_eq!(command, format!("echo {}", "*".repeat(escaped_len)));
        let (title, preview): (String, String) = state
            .query_row("SELECT title, preview FROM threads", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .expect("thread");
        assert_eq!(title.len(), prompt.len());
        assert!(!title.contains(VALUE) && !preview.contains(VALUE));
        // Read while Codex's connections are open: closing them checkpoints too.
        for entry in fs::read_dir(home.path()).expect("read_dir") {
            let path = entry.expect("entry").path();
            let bytes = fs::read(&path).expect("read");
            assert!(
                !bytes.windows(20).any(|w| w == &VALUE.as_bytes()[..20]),
                "{} holds the value",
                path.display()
            );
        }
        drop((history, state, logs));
    }

    /// How many times the files under `home` hold the value, raw.
    fn raw_copies(home: &Path) -> usize {
        let needle = &VALUE.as_bytes()[..20];
        fs::read_dir(home)
            .expect("read_dir")
            .map(|entry| fs::read(entry.expect("entry").path()).expect("read"))
            .map(|bytes| bytes.windows(needle.len()).filter(|w| w == &needle).count())
            .sum()
    }

    /// A `state_5.sqlite` made as Codex makes it, whose thread row Codex has
    /// rewritten at changing sizes, without `secure_delete`, among other threads.
    fn rewritten_state(prompt_len: usize) -> tempfile::TempDir {
        let home = tempfile::tempdir().expect("tempdir");
        let codex = Connection::open(home.path().join("state_5.sqlite")).expect("open");
        codex
            .execute_batch(
                "PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL;
                 CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, title TEXT, first_user_message TEXT, preview TEXT);",
            )
            .expect("schema");
        let prompt = format!("use {VALUE} ")
            .chars()
            .chain(std::iter::repeat('z'))
            .take(prompt_len)
            .collect::<String>();
        let ids: Vec<String> = (0..12).map(|i| format!("other-{i}")).collect();
        for (i, id) in ids.iter().enumerate() {
            let (id, message) = if i == 6 {
                (THREAD, prompt.as_str())
            } else {
                (id.as_str(), "hello")
            };
            codex
                .execute(
                    "INSERT INTO threads VALUES (?1, 'r', '', ?2, ?2)",
                    params![id, message],
                )
                .expect("insert");
        }
        for n in 0..8_usize {
            codex
                .execute(
                    "UPDATE threads SET title = ?1, preview = ?2, rollout_path = ?3 WHERE id = ?4",
                    params![
                        format!("{VALUE}{}", "t".repeat(n * 5)),
                        format!("{prompt}{}", "y".repeat(n * 13 % 50)),
                        "r".repeat(10 + n * 37 % 290),
                        THREAD
                    ],
                )
                .expect("rewrite");
            codex
                .execute(
                    "UPDATE threads SET rollout_path = ?1 WHERE id = ?2",
                    params!["q".repeat(10 + n * 71 % 290), ids[n % 12]],
                )
                .expect("rewrite other");
        }
        codex
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .expect("checkpoint");
        home
    }

    /// GIVEN a thread row Codex rewrote, leaving older copies of the value in
    /// free pages and in the unused space of live pages
    /// WHEN the helper redacts and finishes
    /// THEN neither the database nor its WAL holds the value.
    #[test]
    fn clears_the_copies_codex_rewrites_left() {
        for prompt_len in [200, 2_000, 6_000] {
            let home = rewritten_state(prompt_len);
            assert!(raw_copies(home.path()) > 1, "fixture leaves no old copy");

            let mut thread = Thread::new(home.path(), THREAD);
            thread.redact(&needles());
            thread.finish();

            assert_eq!(raw_copies(home.path()), 0, "prompt of {prompt_len}");
        }
    }

    /// GIVEN a database over the `VACUUM` size, whose old copies of the value
    /// sit in overflow pages Codex freed
    /// WHEN the helper compacts it
    /// THEN `incremental_vacuum` drops those free pages and their copies; the
    /// copies inside live pages stay.
    #[test]
    fn past_the_vacuum_size_drops_the_free_pages() {
        let home = rewritten_state(6_000);
        let mut thread = Thread::new(home.path(), THREAD);
        thread.redact(&needles());
        let connection = open(&home.path().join("state_5.sqlite")).expect("open");
        let checkpoint = || {
            connection
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .expect("checkpoint")
        };
        let free = || {
            connection
                .query_row("PRAGMA freelist_count", [], |r| r.get::<_, i64>(0))
                .expect("freelist")
        };
        checkpoint();
        let before = raw_copies(home.path());
        assert!(free() > 0, "fixture frees no page");

        compact(&connection, 1, 0);
        checkpoint();

        assert_eq!(free(), 0);
        assert!(raw_copies(home.path()) < before);
    }

    /// GIVEN two threads holding the value
    /// WHEN the helper redacts one of them
    /// THEN the other thread's rows are left alone.
    #[test]
    fn redacts_only_the_event_thread() {
        let home = codex_home();
        let history = Connection::open(home.path().join("thread_history_1.sqlite")).expect("open");
        let item = json!({"text": VALUE}).to_string();
        for thread in [THREAD, "other"] {
            history
                .execute(
                    "INSERT INTO thread_items VALUES (?1, 't', 'i', ?2)",
                    params![thread, item],
                )
                .expect("insert");
        }

        let mut thread = Thread::new(home.path(), THREAD);
        thread.redact(&needles());
        thread.finish();

        let other: String = history
            .query_row(
                "SELECT item_json FROM thread_items WHERE thread_id = 'other'",
                [],
                |row| row.get(0),
            )
            .expect("other");
        assert_eq!(other, item);
    }

    /// GIVEN a home reached through a symlinked folder, as macOS's `/var` is
    /// WHEN the helper redacts
    /// THEN it still redacts the thread's rows.
    #[test]
    fn redacts_through_a_symlinked_folder() {
        let target = codex_home();
        Connection::open(target.path().join("thread_history_1.sqlite"))
            .expect("open")
            .execute(
                "INSERT INTO thread_items VALUES (?1, 't', 'i', ?2)",
                params![THREAD, json!({"text": VALUE}).to_string()],
            )
            .expect("insert");
        let link = tempfile::tempdir().expect("tempdir");
        let home = link.path().join("home");
        std::os::unix::fs::symlink(target.path(), &home).expect("symlink");

        let mut thread = Thread::new(&home, THREAD);
        thread.redact(&needles());
        thread.finish();

        assert_eq!(raw_copies(target.path()), 0);
    }

    /// GIVEN a home whose thread history is a symlink and that has no state or
    /// logs database
    /// WHEN the helper redacts
    /// THEN it creates no database and does not write through the symlink.
    #[test]
    fn skips_missing_and_symlinked_databases() {
        let home = tempfile::tempdir().expect("tempdir");
        let target = codex_home();
        let real = target.path().join("thread_history_1.sqlite");
        Connection::open(&real)
            .expect("open")
            .execute(
                "INSERT INTO thread_items VALUES (?1, 't', 'i', ?2)",
                params![THREAD, json!({"text": VALUE}).to_string()],
            )
            .expect("insert");
        std::os::unix::fs::symlink(&real, home.path().join("thread_history_1.sqlite"))
            .expect("symlink");

        let mut thread = Thread::new(home.path(), THREAD);
        thread.redact(&needles());
        thread.finish();

        let kept: String = Connection::open(&real)
            .expect("open")
            .query_row("SELECT item_json FROM thread_items", [], |row| row.get(0))
            .expect("item");
        assert!(kept.contains("ghp_FakeValue"));
        assert!(!home.path().join("state_5.sqlite").exists());
    }
}
