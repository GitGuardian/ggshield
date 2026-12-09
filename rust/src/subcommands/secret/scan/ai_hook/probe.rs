//! The hook's half of `ggshield machine doctor --probe`, as in probe.py.
//!
//! With `GGSHIELD_AI_HOOK_PROBE` set, the hook skips the replay and the verdict
//! cache, sends no agent-origin marker, and reports each step on stderr as one
//! `ggshield-probe: {json}` line.

use serde_json::{Map, Value};

const PROBE_ENV_VAR: &str = "GGSHIELD_AI_HOOK_PROBE";
const REPORT_PREFIX: &str = "ggshield-probe:";

fn id() -> Option<String> {
    std::env::var(PROBE_ENV_VAR)
        .ok()
        .filter(|id| !id.is_empty())
}

pub fn is_probing() -> bool {
    id().is_some()
}

/// Under `machine doctor --probe`, tell doctor the hook reached `step`.
pub fn report(step: &str, fields: &[(&str, &str)]) {
    let Some(id) = id() else {
        return;
    };
    let mut line = Map::new();
    line.insert("id".into(), id.into());
    line.insert("step".into(), step.into());
    for (name, value) in fields {
        line.insert((*name).into(), (*value).into());
    }
    eprintln!("{REPORT_PREFIX} {}", Value::Object(line));
}
