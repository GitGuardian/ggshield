//! The status file of an agent, which `machine doctor` reads. The AI hook keeps
//! its last run in the same file, and `machine setup` adds when it configured the
//! hook.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use gg_fs::locations::{Dir, Locations};
use gg_fs::{ReadOptions, Trust, WriteOptions, create_dir_all, read_to_string_with, write_with};
use serde_json::{Map, Value, from_str};

use crate::ai_agent::Agent;

/// The version of the status file. A file of another version is replaced.
const STATUS_VERSION: u64 = 1;

/// What the status file of an agent records. A time is in seconds since the Unix
/// epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookStatus {
    /// When `machine setup` configured the hook.
    pub configured_at: Option<i64>,
    /// When the hook last ran.
    pub last_run: Option<i64>,
    /// When the hook last scanned a document.
    pub last_scan: Option<i64>,
    /// How the last run ended, such as `scanned` or `failed`.
    pub last_outcome: Option<String>,
    /// Why the last run failed.
    pub last_error: Option<String>,
}

/// Records in the status file of `agent` that `machine setup` configured its
/// hook now. The other fields of the file are kept. A failure is ignored: the
/// file only informs `machine doctor`.
pub fn mark_configured(agent: Agent) {
    let Some(path) = status_path(agent) else {
        return;
    };
    let mut status = read_fields(&path).unwrap_or_default();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    status.insert("version".to_owned(), STATUS_VERSION.into());
    status.insert("configured_at".to_owned(), now.into());
    let Some(cache_dir) = path.parent() else {
        return;
    };
    if create_dir_all(cache_dir).is_err() {
        return;
    }
    let write_options = WriteOptions {
        durable: false,
        ..WriteOptions::private()
    };
    let _ = write_with(&path, Value::Object(status).to_string(), &write_options);
}

/// The status file of `agent`, or `None` when it is missing, cannot be read,
/// is not a file of the user only, or has another version. A field of another
/// type is absent.
pub fn read_status(agent: Agent) -> Option<HookStatus> {
    let fields = read_fields(&status_path(agent)?)?;
    let time = |key: &str| fields.get(key).and_then(Value::as_i64);
    let text = |key: &str| fields.get(key).and_then(Value::as_str).map(str::to_owned);
    Some(HookStatus {
        configured_at: time("configured_at"),
        last_run: time("last_run"),
        last_scan: time("last_scan"),
        last_outcome: text("last_outcome"),
        last_error: text("last_error"),
    })
}

/// The status file of `agent`, in the cache directory.
fn status_path(agent: Agent) -> Option<PathBuf> {
    let cache_dir = Locations::current().dir(Dir::Cache).ok()?;
    Some(cache_dir.join(format!("ai_hook_status_{}.json", agent.name())))
}

/// The fields of the status file at `path`, when it is a file of the user only
/// and has the current version.
fn read_fields(path: &Path) -> Option<Map<String, Value>> {
    let read_options = ReadOptions {
        trust: Trust::Caller,
        ..ReadOptions::default()
    };
    read_to_string_with(path, &read_options)
        .ok()
        .and_then(|text| from_str::<Map<String, Value>>(&text).ok())
        .filter(|status| status.get("version").and_then(Value::as_u64) == Some(STATUS_VERSION))
}
