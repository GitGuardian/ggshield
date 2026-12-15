//! The status file of an agent, which `machine doctor` reads. The AI hook keeps
//! its last run in the same file, and `machine setup` adds when it configured the
//! hook.

use std::time::{SystemTime, UNIX_EPOCH};

use gg_fs::locations::{Dir, Locations};
use gg_fs::{ReadOptions, Trust, WriteOptions, create_dir_all, read_to_string_with, write_with};
use serde_json::{Map, Value, from_str};

use crate::ai_agent::Agent;

/// The version of the status file. A file of another version is replaced.
const STATUS_VERSION: u64 = 1;

/// Records in the status file of `agent` that `machine setup` configured its
/// hook now. The other fields of the file are kept. A failure is ignored: the
/// file only informs `machine doctor`.
pub fn mark_configured(agent: Agent) {
    let Ok(cache_dir) = Locations::current().dir(Dir::Cache) else {
        return;
    };
    let path = cache_dir.join(format!("ai_hook_status_{}.json", agent.name()));
    let read_options = ReadOptions {
        trust: Trust::Caller,
        ..ReadOptions::default()
    };
    let mut status = read_to_string_with(&path, &read_options)
        .ok()
        .and_then(|text| from_str::<Map<String, Value>>(&text).ok())
        .filter(|status| status.get("version").and_then(Value::as_u64) == Some(STATUS_VERSION))
        .unwrap_or_default();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    status.insert("version".to_owned(), STATUS_VERSION.into());
    status.insert("configured_at".to_owned(), now.into());
    if create_dir_all(&cache_dir).is_err() {
        return;
    }
    let write_options = WriteOptions {
        durable: false,
        ..WriteOptions::private()
    };
    let _ = write_with(&path, Value::Object(status).to_string(), &write_options);
}
