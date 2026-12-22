//! Shadow count: how many actions a detector turned off for AI hooks would unblock.
//!
//! Off unless `GITGUARDIAN_AI_HOOK_SHADOW_DETECTOR` names a detector group. It never
//! changes an answer. The counts stay in the cache dir and are not sent.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cache::CacheKey;
use crate::subcommands::secret::scan::ai_hook::config;
use crate::subcommands::secret::scan::ai_hook::context;
use crate::subcommands::secret::scan::ai_hook::secure_file;

pub const DETECTOR_ENV_VAR: &str = "GITGUARDIAN_AI_HOOK_SHADOW_DETECTOR";

const FILENAME: &str = "ai_hook_shadow.json";
const LOCK_FILENAME: &str = "ai_hook_shadow.lock";
/// Agents wait for the hook to exit, so a count that cannot get the lock in time is skipped.
const LOCK_TIMEOUT: Duration = Duration::from_millis(50);

/// How many tool calls are remembered, to count the hooks before and after one call
/// as one action. Calls of parallel agents interleave.
const MAX_RECENT_ACTIONS: usize = 256;

/// What the findings of one event say about the detector, after every filter.
#[derive(Debug, Default, PartialEq)]
pub struct Findings {
    /// A finding of the detector blocks.
    pub surfaced: bool,
    /// A finding of the detector was dropped by the dashboard or by a local rule.
    pub excluded: bool,
    /// A blocking finding of the detector works, or already has an incident.
    pub known_positive: bool,
    /// Something else blocks too.
    pub other_blocker: bool,
    /// The agent goes on whatever the answer, so there is nothing to unblock.
    pub advisory: bool,
    /// Part of the event could not be scanned, so the answer without the detector
    /// is unknown.
    pub incomplete: bool,
}

impl Findings {
    pub fn merge(&mut self, other: &Findings) {
        self.surfaced |= other.surfaced;
        self.excluded |= other.excluded;
        self.known_positive |= other.known_positive;
        self.other_blocker |= other.other_blocker;
        self.advisory |= other.advisory;
        self.incomplete |= other.incomplete;
    }

    fn outcomes(&self) -> BTreeSet<Outcome> {
        let unblocked = self.surfaced && !self.other_blocker && !self.advisory;
        [
            (Outcome::Scanned, true),
            (Outcome::Surfaced, self.surfaced),
            (Outcome::Excluded, self.excluded),
            (Outcome::PredictedUnblocked, unblocked),
            (
                Outcome::PredictedKnownPositive,
                unblocked && self.known_positive,
            ),
        ]
        .into_iter()
        .filter_map(|(outcome, happened)| happened.then_some(outcome))
        .collect()
    }
}

/// One scanned event, to count once the agent has its answer.
#[derive(Debug, PartialEq)]
pub struct Run {
    pub detector: String,
    pub event: Value,
    pub findings: Findings,
    pub latency: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Scanned,
    Surfaced,
    Excluded,
    PredictedUnblocked,
    PredictedKnownPositive,
}

impl Outcome {
    const ALL: [Outcome; 5] = [
        Outcome::Scanned,
        Outcome::Surfaced,
        Outcome::Excluded,
        Outcome::PredictedUnblocked,
        Outcome::PredictedKnownPositive,
    ];
}

/// The counts of one detector.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Counts {
    actions: BTreeMap<Outcome, u64>,
    /// Hook runs by scan time, in milliseconds rounded up to a power of two.
    runs_by_latency_ms: BTreeMap<u64, u64>,
    /// The last tool calls, oldest first: a hash of their ids and what was counted.
    recent_actions: Vec<(String, BTreeSet<Outcome>)>,
}

impl Counts {
    /// Adds one hook run. An outcome counts once per action.
    fn add(&mut self, action: Option<String>, outcomes: BTreeSet<Outcome>, latency: Duration) {
        let latency = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX >> 1);
        *self
            .runs_by_latency_ms
            .entry(latency.next_power_of_two())
            .or_default() += 1;

        let mut counted = BTreeSet::new();
        if let Some(action) = action {
            let recent = &mut self.recent_actions;
            if let Some(index) = recent.iter().position(|(key, _)| *key == action) {
                counted = recent.remove(index).1;
            } else if recent.len() >= MAX_RECENT_ACTIONS {
                recent.remove(0);
            }
            recent.push((action, &counted | &outcomes));
        }
        for outcome in outcomes.difference(&counted) {
            *self.actions.entry(*outcome).or_default() += 1;
        }
    }

    fn report(&self) -> Value {
        let count = |outcome| self.actions.get(&outcome).copied().unwrap_or_default();
        let scanned = count(Outcome::Scanned).max(1) as f64;
        let actions: BTreeMap<Outcome, u64> = Outcome::ALL
            .into_iter()
            .map(|outcome| (outcome, count(outcome)))
            .collect();
        let per_1000: BTreeMap<Outcome, f64> = actions
            .iter()
            .filter(|(outcome, _)| **outcome != Outcome::Scanned)
            .map(|(outcome, count)| (*outcome, *count as f64 * 1000.0 / scanned))
            .collect();
        let mut report = json!(self);
        report["actions"] = json!(actions);
        report["per_1000_scanned_actions"] = json!(per_1000);
        // The hook does not learn what happens after its answer, nor count the
        // actions it could not scan.
        report["confirmed"] = "unavailable".into();
        report["unscanned"] = "unavailable".into();
        report
    }
}

/// The tool call of an event, as a hash. `None` for an event without a call id, which
/// is an action of its own.
fn action_key(raw: &Value) -> Option<String> {
    let id = context::first_str(raw, &["tool_use_id", "tool_call_id"]);
    let session = context::first_str(raw, &["session_id", "conversation_id"]);
    (!id.is_empty()).then(|| CacheKey::new(&[session, id]).as_str().to_owned())
}

/// Counts one scanned event. Best effort: neither a lost write nor a panic here
/// changes the exit code of the hook. It can wait for the lock, so the answer goes first.
pub fn record(run: &Run) {
    if run.findings.incomplete || !context::is_agent_invoked(&run.event) {
        return;
    }
    let _ = std::panic::catch_unwind(|| write(run, LOCK_TIMEOUT));
}

/// Whether `file` could be locked in time. A stuck hook must not hold up the others.
fn lock_within(file: &File, timeout: Duration) -> bool {
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return true,
            Err(TryLockError::WouldBlock) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return false,
        }
    }
}

fn write(run: &Run, lock_timeout: Duration) -> std::io::Result<()> {
    let Some(dir) = config::cache_dir() else {
        return Ok(());
    };
    secure_file::create_dir_private(&dir)?;
    // Hooks run in parallel, and each run must add to the counts of the others.
    // Windows refuses to lock a file opened to append only.
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join(LOCK_FILENAME))?;
    if !lock_within(&lock, lock_timeout) {
        return Ok(());
    }

    let path = dir.join(FILENAME);
    let mut reports: BTreeMap<String, Value> = secure_file::read_if_trusted(&path)
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let mut counts: Counts = reports
        .remove(&run.detector)
        .and_then(|report| serde_json::from_value(report).ok())
        .unwrap_or_default();
    counts.add(action_key(&run.event), run.findings.outcomes(), run.latency);
    reports.insert(run.detector.clone(), counts.report());

    // Renamed, so that a killed hook cannot leave half a file.
    let temp = dir.join(format!("{FILENAME}.tmp"));
    secure_file::write_private(&temp, &serde_json::to_string_pretty(&reports)?)?;
    std::fs::rename(&temp, &path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(findings: Findings) -> Run {
        Run {
            detector: "generic".into(),
            event: json!({}),
            findings,
            latency: Duration::ZERO,
        }
    }

    fn surfaced() -> BTreeSet<Outcome> {
        Findings {
            surfaced: true,
            ..Findings::default()
        }
        .outcomes()
    }

    /// GIVEN a tool call that passes the hook before it and is blocked by the hook
    /// after it, then a call with another id, then two events without an id
    /// WHEN each hook run is counted
    /// THEN the first call is one action, and every other event is its own action.
    #[test]
    fn the_hooks_of_one_tool_call_are_one_action() {
        let mut counts = Counts::default();
        let key = |id: &str| action_key(&json!({"session_id": "s", "tool_use_id": id}));
        let mut add = |action, outcomes| counts.add(action, outcomes, Duration::from_millis(100));

        add(key("a"), Findings::default().outcomes());
        add(key("a"), surfaced());
        add(key("b"), surfaced());
        add(action_key(&json!({"session_id": "s"})), surfaced());
        add(action_key(&json!({"session_id": "s"})), surfaced());

        assert_eq!(counts.actions[&Outcome::Scanned], 4);
        assert_eq!(counts.actions[&Outcome::PredictedUnblocked], 4);
        assert_eq!(counts.runs_by_latency_ms, BTreeMap::from([(128, 5)]));
    }

    /// GIVEN a hook that never releases the lock
    /// WHEN another hook counts its event
    /// THEN it soon gives up, and writes nothing.
    #[test]
    fn a_stuck_hook_does_not_hold_up_the_others() {
        let (_guard, dir) = super::super::verdict_cache::with_cache_dir();
        let stuck = File::create(dir.path().join(LOCK_FILENAME)).expect("lock file");
        stuck.lock().expect("lock");

        let started = Instant::now();
        record(&run(Findings::default()));

        // The bound, with a margin for a slow machine.
        assert!(started.elapsed() < Duration::from_millis(250));

        assert!(!dir.path().join(FILENAME).exists());
    }

    /// GIVEN hooks that run in parallel
    /// WHEN each counts its event
    /// THEN no count is lost, and the rates are per 1,000 scanned actions.
    #[test]
    fn parallel_hooks_lose_no_count() {
        let (_guard, dir) = super::super::verdict_cache::with_cache_dir();
        std::thread::scope(|scope| {
            for index in 0..8 {
                scope.spawn(move || {
                    let findings = Findings {
                        surfaced: index == 0,
                        ..Findings::default()
                    };
                    write(&run(findings), Duration::from_secs(30)).expect("write");
                });
            }
        });

        let raw = std::fs::read_to_string(dir.path().join(FILENAME)).expect("report");
        let report: Value = serde_json::from_str(&raw).expect("json");
        assert_eq!(report["generic"]["actions"]["scanned"], 8);
        assert_eq!(
            report["generic"]["per_1000_scanned_actions"]["predicted_unblocked"],
            125.0
        );
    }
}
