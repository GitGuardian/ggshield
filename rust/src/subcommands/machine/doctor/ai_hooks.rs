//! The checks of the AI hooks: the settings of each agent hold the hook, and the
//! hook of each agent scanned when it last ran. As root, both read the home of
//! each user, as that user.

use std::fs::canonicalize;
use std::path::Path;

use chrono::{Local, TimeZone};
use gg_fs::locations::{Dir, Locations};
use serde::{Deserialize, Serialize};

use crate::ai_agent::{
    Agent, HookCommand, HookDoubt, HookFileStatus, HookState, HookStatus, hook_command, read_status,
};
use crate::error::Error;
use crate::machine_users::{Privilege, resolve_targets};
use crate::output::styled;
use crate::subcommands::machine::doctor::{Check, FAILED, Outcome, PASSED, WARNING};
use crate::utils::now;
#[cfg(unix)]
use crate::utils::run_as_user::run_as_user;

/// The detail of the check of the hooks: the settings hold the hook, which does
/// not prove that the agent runs it.
const HOOKS_DETAIL: &str = "configured = in the agent's settings";
/// How to prove that an agent runs its hook.
const VERIFY_HINT: &str =
    "run `ggshield machine doctor --verify <agent>` to prove an agent runs it";
/// The fix of a hook that the settings miss, for the current user.
const SETUP_FIX: &str = "Run: ggshield machine setup";

/// The checks of the AI hooks and of their activity.
pub struct AiHookChecks {
    pub hooks: Check,
    pub activity: Check,
}

/// What the AI hooks of one user show.
#[derive(Debug, Default, Serialize, Deserialize)]
struct UserReport {
    /// The hook of each detected agent, sorted by name.
    hooks: Vec<AgentHooks>,
    /// What the hook of each detected agent last did, in the order of detection.
    activity: Vec<Activity>,
}

/// The hook of one agent.
#[derive(Debug, Serialize, Deserialize)]
struct AgentHooks {
    /// Whether the hook is configured and not turned off.
    ok: bool,
    lines: Vec<String>,
    /// What the summary says of a hook that the agent may not run.
    notice: Option<String>,
}

/// What the hook of one agent last did.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Activity {
    /// Whether the hook scans, as far as this machine knows.
    scans: bool,
    line: String,
}

/// Checks the AI hooks of the current user, with the settings of the project in
/// the current directory, or, as root, of each user without a project. Must run
/// while the process has no other thread. The error is a home that cannot be
/// found.
pub fn check() -> Result<AiHookChecks, Error> {
    let command = hook_command().ok();
    if Privilege::current() == Privilege::Root {
        return Ok(check_each_user(command.as_ref()));
    }
    let home = Locations::current().dir(Dir::Home)?;
    let report = user_report(&home, Some(Path::new("")), command.as_ref(), SETUP_FIX);
    Ok(AiHookChecks {
        hooks: user_hooks_check(report.hooks),
        activity: activity_check(report.activity),
    })
}

/// The check of the hooks of the current user, from the hook of each agent.
fn user_hooks_check(hooks: Vec<AgentHooks>) -> Check {
    if hooks.is_empty() {
        return no_agent("AI hooks");
    }
    let ok = hooks.iter().all(|hooks| hooks.ok);
    let mut lines = Vec::new();
    let mut notices = Vec::new();
    for hooks in hooks {
        lines.extend(hooks.lines);
        notices.extend(hooks.notice);
    }
    Check::new(
        "AI hooks",
        ok.into(),
        &format!("{HOOKS_DETAIL}; {VERIFY_HINT}"),
    )
    .with_lines(lines)
    .with_notices(notices)
}

/// The checks of the AI hooks of each user of the machine, as root.
fn check_each_user(command: Option<&HookCommand>) -> AiHookChecks {
    let targets = match resolve_targets(None, None) {
        Ok(targets) => targets,
        Err(error) => {
            let detail = format!("could not list the users: {error}");
            let failed = |name| Check::new(name, Outcome::Failed, &detail);
            return AiHookChecks {
                hooks: failed("AI hooks"),
                activity: failed("AI hook activity"),
            };
        }
    };
    each_user_checks(targets.into_iter().map(|target| {
        let read = || Ok(user_report(&target.home, None, command, ""));
        // As the user, so that a symbolic link of the user cannot make root read
        // a file that the user cannot.
        let report = match target.uid {
            #[cfg(unix)]
            Some(uid) => run_as_user(uid, &target.home, read).map_err(|error| error.to_string()),
            _ => read(),
        };
        (target.username, report)
    }))
}

/// The checks of the AI hooks of several users, from the name of each and its
/// report, or why it could not be read, with the setup as root as their only fix.
fn each_user_checks(
    reports: impl IntoIterator<Item = (String, Result<UserReport, String>)>,
) -> AiHookChecks {
    let mut hooks_ok = true;
    let mut hook_lines = Vec::new();
    let mut notices = Vec::new();
    let mut activity = Vec::new();
    for (username, report) in reports {
        let report = match report {
            Ok(report) => report,
            Err(error) => {
                let line = format!("{username}: could not check ({error})");
                hooks_ok = false;
                hook_lines.push(line.clone());
                activity.push(Activity { scans: false, line });
                continue;
            }
        };
        if !report.hooks.is_empty() {
            hook_lines.push(format!("{username}:"));
        }
        for hooks in report.hooks {
            hooks_ok &= hooks.ok;
            hook_lines.extend(hooks.lines.iter().map(|line| format!("  {line}")));
            notices.extend(hooks.notice.map(|notice| format!("{username}: {notice}")));
        }
        activity.extend(report.activity.into_iter().map(|agent| Activity {
            scans: agent.scans,
            line: format!("{username}: {}", agent.line),
        }));
    }
    let hooks = if hook_lines.is_empty() {
        no_agent("AI hooks")
    } else {
        Check::new("AI hooks", hooks_ok.into(), HOOKS_DETAIL)
            .with_fix(if hooks_ok {
                ""
            } else {
                "run `ggshield machine setup` as root"
            })
            .with_lines(hook_lines)
            .with_notices(notices)
    };
    AiHookChecks {
        hooks,
        activity: activity_check(activity),
    }
}

/// The check of what each hook last did, from the `activity` of each agent.
fn activity_check(activity: Vec<Activity>) -> Check {
    if activity.is_empty() {
        return no_agent("AI hook activity");
    }
    Check::new(
        "AI hook activity",
        activity.iter().all(|agent| agent.scans).into(),
        "what each hook last did on this machine",
    )
    .with_fix(
        "run `ggshield machine doctor --probe <agent>` to see where it stops; the row updates on \
         the agent's next run",
    )
    .with_lines(activity.into_iter().map(|agent| agent.line).collect())
}

/// The check `name` when no agent is installed.
fn no_agent(name: &str) -> Check {
    Check::new(name, Outcome::Passed, "no AI coding assistants detected")
}

/// What the AI hooks of the user of `home` show, with the settings of the
/// project in `project`, if any. `fix` follows a hook that the settings miss.
fn user_report(
    home: &Path,
    project: Option<&Path>,
    command: Option<&HookCommand>,
    fix: &str,
) -> UserReport {
    let mut present: Vec<Agent> = Agent::ALL
        .into_iter()
        .filter(|agent| agent.is_present(home))
        .collect();
    let now = now() as i64;
    let activity = present
        .iter()
        .map(|agent| {
            let activity = describe_activity(read_status(*agent).as_ref(), now);
            Activity {
                scans: activity.scans,
                line: format!("{}: {}", agent.display_name(), activity.line),
            }
        })
        .collect();
    present.sort_by_key(|agent| agent.display_name());
    let hooks = present
        .into_iter()
        .map(|agent| Posture::read(agent, home, project, command).report(fix))
        .collect();
    UserReport { hooks, activity }
}

/// The AI hook configuration of one agent.
struct Posture {
    agent: Agent,
    /// The hook of the settings of the user, or of the managed settings.
    user: HookFileStatus,
    /// The hook of the settings of the project, when it differs from those of
    /// the user and holds a slot of the hook.
    project: Option<HookFileStatus>,
    /// The setting that turns every hook off, if one does.
    disabled_reason: Option<String>,
    /// Why the agent may not run the hook. It never fails the check.
    doubt: Option<HookDoubt>,
    /// Why the agent may ignore its managed settings. It never fails the check.
    managed_warning: Option<String>,
}

impl Posture {
    /// Reads the hook configuration of `agent` for the user of `home`, and in
    /// `project` if any. It writes nothing.
    fn read(
        agent: Agent,
        home: &Path,
        project: Option<&Path>,
        command: Option<&HookCommand>,
    ) -> Self {
        let user = agent.hook_file_status(home, command);
        Self::new(agent, home, project, command, user)
    }

    /// As `read`, for a hook `user` that is already read.
    fn new(
        agent: Agent,
        home: &Path,
        project: Option<&Path>,
        command: Option<&HookCommand>,
        user: HookFileStatus,
    ) -> Self {
        let managed_warning = if is_managed(agent, &user) {
            agent.managed_hooks_warning()
        } else {
            None
        };
        let project_status = project
            .zip(command)
            .filter(|(project, _)| {
                let path = project.join(agent.local_settings_path());
                !is_same_file(&path, &user.path)
            })
            .map(|(project, command)| agent.project_hook_file_status(project, command))
            // A project file without a slot of the hook is only its settings.
            .filter(|status| {
                status.state != HookState::NotConfigured || !status.foreign.is_empty()
            });
        Self {
            agent,
            disabled_reason: agent.hooks_disabled_reason(home, project),
            doubt: hook_doubt(agent, home, &user),
            managed_warning,
            project: project_status,
            user,
        }
    }

    /// What the checks show of the agent. `fix` follows a hook that the settings
    /// of the user miss.
    fn report(&self, fix: &str) -> AgentHooks {
        AgentHooks {
            ok: self.ok(),
            lines: self.lines(fix),
            notice: self.notice(),
        }
    }

    /// What the summary says of a hook that the agent may not run, and how to
    /// settle it.
    fn notice(&self) -> Option<String> {
        let problem = match &self.doubt {
            Some(HookDoubt::HooksOff(reason)) => format!(
                "{reason}. Turn hooks on, open Codex and type /hooks to review the ggshield hook"
            ),
            Some(HookDoubt::HandlerOff) => "Codex skips the ggshield hook: it is turned off. Open \
                                            Codex and type /hooks to review it"
                .to_owned(),
            Some(HookDoubt::NoApproval) => "Codex may be waiting for approval of the ggshield \
                                            hook. Open Codex and type /hooks to review it"
                .to_owned(),
            None => self.managed_warning.clone()?,
        };
        Some(format!(
            "{problem}, then run `ggshield machine doctor --verify codex`."
        ))
    }

    /// Whether the hook is configured and not turned off.
    fn ok(&self) -> bool {
        self.user.state == HookState::Configured && self.disabled_reason.is_none()
    }

    /// One line for the agent, then one per fact about it. `fix` follows a hook
    /// that the settings of the user miss.
    fn lines(&self, fix: &str) -> Vec<String> {
        let mark = match self.user.state {
            HookState::Configured => styled("✓", PASSED),
            HookState::Partial => warning_mark(),
            HookState::NotConfigured | HookState::Unreadable => styled("✗", FAILED),
        };
        let mut text = describe_hook_file(&self.user, fix);
        if is_managed(self.agent, &self.user) {
            text += &format!(", managed machine-wide in {}", self.user.path.display());
        }
        let mut lines = vec![format!("{mark} {}  {text}", self.agent.display_name())];
        if let Some(reason) = &self.disabled_reason {
            lines.push(format!("{}   hooks do not run: {reason}", warning_mark()));
        }
        let doubt = self.doubt.as_ref().map(HookDoubt::hint);
        if let Some(hint) = doubt.or(self.managed_warning.as_deref()) {
            lines.push(format!("{}   hint: {hint}", warning_mark()));
        }
        if let Some(project) = &self.project {
            let mark = if project.state == HookState::Configured {
                styled("✓", PASSED)
            } else {
                warning_mark()
            };
            lines.push(format!(
                "{mark}   this project ({}): {}",
                project.path.display(),
                describe_hook_file(project, "")
            ));
        }
        lines
    }
}

/// Why `agent` may not run its hook `user`, if it is configured. A managed hook
/// runs by policy: there is no approval to wait for.
fn hook_doubt(agent: Agent, home: &Path, user: &HookFileStatus) -> Option<HookDoubt> {
    if is_managed(agent, user) || user.state != HookState::Configured {
        return None;
    }
    agent.hook_doubt(home)
}

fn warning_mark() -> String {
    styled("!", WARNING)
}

/// Whether `status` is the hook of the managed settings of `agent`.
fn is_managed(agent: Agent, status: &HookFileStatus) -> bool {
    agent
        .managed_settings_path()
        .is_some_and(|path| path == status.path)
}

/// Whether `left` and `right` are the same file. A path that cannot be resolved
/// is another file.
fn is_same_file(left: &Path, right: &Path) -> bool {
    match (canonicalize(left), canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// The state of the hook of a settings file in a few words, then `fix` when the
/// hook is not configured.
fn describe_hook_file(status: &HookFileStatus, fix: &str) -> String {
    match status.state {
        HookState::Configured => return "configured".to_owned(),
        HookState::Unreadable => {
            return format!(
                "unreadable: {}",
                status.error.as_deref().unwrap_or_default()
            );
        }
        HookState::Partial | HookState::NotConfigured => {}
    }
    let mut problems = Vec::new();
    // A file without the hook misses every event, so the missing events are
    // listed only next to a partial hook or a foreign slot.
    if !status.missing.is_empty()
        && (status.state == HookState::Partial || !status.foreign.is_empty())
    {
        problems.push(format!("{} missing", status.missing.join(", ")));
    }
    if !status.foreign.is_empty() {
        problems.push(format!(
            "another command holds the hook slot ({}) in {}, remove it",
            status.foreign.join(", "),
            status.path.display()
        ));
    }
    let mut text = status.state.to_string();
    if !problems.is_empty() {
        text += &format!(": {}", problems.join("; "));
    }
    if fix.is_empty() {
        text
    } else {
        format!("{text}. {fix}")
    }
}

/// Whether the hook scans, as far as this machine knows, and what it last did,
/// at the time `now`. A missing status file passes, because an older ggshield
/// did not write one.
fn describe_activity(status: Option<&HookStatus>, now: i64) -> Activity {
    let default = HookStatus::default();
    let status = status.unwrap_or(&default);
    let activity = |scans, line: String| Activity { scans, line };
    let Some(last_run) = status.last_run else {
        return if status.configured_at.is_none() {
            activity(true, "no data".to_owned())
        } else {
            activity(true, "configured, never ran".to_owned())
        };
    };
    if status.last_outcome.as_deref() == Some("failed") {
        let error = status.last_error.as_deref().unwrap_or_default();
        return match status.last_scan {
            None => activity(false, format!("runs but never scanned: {error}")),
            Some(last_scan) => activity(
                false,
                format!("runs but not scanning since {}: {error}", date(last_scan)),
            ),
        };
    }
    match status.last_scan {
        None => activity(
            true,
            format!("ran {}, nothing to scan yet", ago(now - last_run)),
        ),
        Some(last_scan) => activity(true, format!("last scan {}", ago(now - last_scan))),
    }
}

/// How long ago something happened, `seconds` ago, in a few characters.
fn ago(seconds: i64) -> String {
    if seconds < 60 {
        return "just now".to_owned();
    }
    let minutes = seconds / 60;
    if minutes < 60 {
        return format!("{minutes}m ago");
    }
    let hours = minutes / 60;
    if hours < 48 {
        format!("{hours}h ago")
    } else {
        format!("{}d ago", hours / 24)
    }
}

/// The local date of `timestamp`, such as `Mon 05 Jan 14:30`, or the number when
/// it is no date.
fn date(timestamp: i64) -> String {
    match Local.timestamp_opt(timestamp, 0).single() {
        Some(date) => date.format("%a %d %b %H:%M").to_string(),
        None => timestamp.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{create_dir_all, write};
    use std::path::PathBuf;

    use anstream::adapter::strip_str;
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::subcommands::machine::doctor::{in_home, render};

    /// GIVEN a home where the Grok Build CLI is the only agent
    /// WHEN its hook is read, before and after the setup installs it
    /// THEN it is missing with its fix, then configured with its activity.
    #[test]
    fn the_grok_hook_is_reported_missing_then_configured() {
        let (missing, configured) = in_home(|home| {
            create_dir_all(home.join(".grok")).expect("mkdir");
            let ggshield = home.join("ggshield");
            write(&ggshield, "").expect("write");
            let command = HookCommand::new(&ggshield);
            let report = || {
                let report = user_report(home, None, Some(&command), SETUP_FIX);
                let hooks: Vec<(bool, String)> = report
                    .hooks
                    .iter()
                    .map(|hooks| (hooks.ok, strip_str(&hooks.lines.join("\n")).to_string()))
                    .collect();
                let activity: Vec<String> = report
                    .activity
                    .into_iter()
                    .map(|agent| agent.line)
                    .collect();
                (hooks, activity)
            };
            let missing = report();
            Agent::Grok
                .install_global_hooks(home, &command)
                .expect("the install succeeds");
            (missing, report())
        });

        let expected = |ok, hook: &str, activity: &str| {
            (vec![(ok, hook.to_owned())], vec![activity.to_owned()])
        };
        assert_eq!(
            missing,
            expected(
                false,
                "✗ Grok Build CLI  not configured. Run: ggshield machine setup",
                "Grok Build CLI: no data"
            )
        );
        assert_eq!(
            configured,
            expected(
                true,
                "✓ Grok Build CLI  configured",
                "Grok Build CLI: configured, never ran"
            )
        );
    }

    fn status(state: HookState, missing: &[&str], foreign: &[&str]) -> HookFileStatus {
        HookFileStatus {
            path: PathBuf::from("hooks.json"),
            state,
            missing: missing.iter().map(|event| (*event).to_owned()).collect(),
            foreign: foreign.iter().map(|event| (*event).to_owned()).collect(),
            command: None,
            error: None,
        }
    }

    /// GIVEN the hook of a settings file
    /// WHEN it is described
    /// THEN the missing events show next to a partial hook or a foreign slot
    /// only, a foreign slot names the file, and the fix follows a hook that is
    /// not configured.
    #[parameterized(
        configured = { HookState::Configured, &[], &[], "configured" },
        partial = { HookState::Partial, &["Stop"], &[], "partial: Stop missing. fix" },
        not_configured = { HookState::NotConfigured, &["A", "B"], &[], "not configured. fix" },
        foreign = {
            HookState::NotConfigured,
            &["A"],
            &["A"],
            "not configured: A missing; another command holds the hook slot (A) in hooks.json, \
             remove it. fix"
        },
    )]
    fn a_hook_file_in_a_few_words(
        state: HookState,
        missing: &[&str],
        foreign: &[&str],
        expected: &str,
    ) {
        assert_eq!(
            describe_hook_file(&status(state, missing, foreign), "fix"),
            expected
        );
    }

    /// The summary of the checks of the hooks of `posture`, for the current user,
    /// then for the user `alice` of a machine checked as root.
    fn summaries(posture: &Posture) -> [String; 2] {
        let summary = |hooks: Check| {
            assert_eq!(hooks.outcome, Outcome::Passed);
            let text = strip_str(&render(&[hooks])).to_string();
            text.split_once("\n\n").expect("a summary").1.to_owned()
        };
        let report = UserReport {
            hooks: vec![posture.report("")],
            activity: Vec::new(),
        };
        [
            summary(user_hooks_check(vec![posture.report("")])),
            summary(each_user_checks([("alice".to_owned(), Ok(report))]).hooks),
        ]
    }

    /// The Codex hook in the settings of the user of `home`, with an approval of
    /// each handler that holds the lines `approval`, if any.
    fn codex_posture(home: &Path, approval: Option<&str>, managed: bool) -> Posture {
        let executable = home.join("ggshield");
        write(&executable, "").expect("the executable is written");
        Agent::Codex
            .install_global_hooks(home, &HookCommand::new(&executable))
            .expect("the install succeeds");
        let hooks = Agent::Codex.global_settings_path(home);
        if let Some(approval) = approval {
            let config: String = ["pre_tool_use", "post_tool_use", "user_prompt_submit"]
                .iter()
                .map(|event| {
                    format!(
                        "[hooks.state.'{}:{event}:0:0']\n{approval}\n",
                        hooks.display()
                    )
                })
                .collect();
            write(hooks.with_file_name("config.toml"), config).expect("the config is written");
        }
        let mut user = status(HookState::Configured, &[], &[]);
        user.path = if managed {
            Agent::Codex
                .managed_settings_path()
                .expect("Codex has managed settings")
        } else {
            hooks
        };
        Posture::new(Agent::Codex, home, None, None, user)
    }

    /// GIVEN the configured hook of Codex, in the settings of the user or managed,
    /// and what `config.toml` records of its handlers
    /// WHEN the hooks are checked, for the current user and as root
    /// THEN the check passes, and the summary tells a hook turned off from one
    /// that may wait for approval, says nothing of an approved or managed one,
    /// and names the user as root.
    #[parameterized(
        turned_off = {
            Some("trusted_hash = 'sha256:00'\nenabled = false"),
            false,
            Some("Codex skips the ggshield hook: it is turned off.")
        },
        inconclusive = {
            None,
            false,
            Some("Codex may be waiting for approval of the ggshield hook.")
        },
        without_a_trusted_hash = {
            Some("enabled = true"),
            false,
            Some("Codex may be waiting for approval of the ggshield hook.")
        },
        trusted = { Some("trusted_hash = 'sha256:00'"), false, None },
        managed = { None, true, None },
    )]
    fn the_summary_of_the_codex_approval(
        approval: Option<&str>,
        managed: bool,
        expected: Option<&str>,
    ) {
        let home = tempdir().expect("a temporary folder");
        let mut posture = codex_posture(home.path(), approval, managed);
        // It depends on the Codex of the machine that runs the test.
        posture.managed_warning = None;

        let summaries = summaries(&posture);

        let expected = ["", "alice: "].map(|user| match expected {
            None => "This machine is correctly set up.".to_owned(),
            Some(problem) => format!(
                "This machine is correctly set up, except for the Codex hook.\n{user}{problem} \
                 Open Codex and type /hooks to review it, then run `ggshield machine doctor \
                 --verify codex`."
            ),
        });
        assert_eq!(summaries, expected);
    }

    /// GIVEN a managed hook, and a Codex too old to read it
    /// WHEN the hooks are checked
    /// THEN the check passes, and the summary asks to upgrade Codex.
    #[test]
    fn the_summary_of_an_ignored_managed_hook() {
        let home = tempdir().expect("a temporary folder");
        let mut posture = codex_posture(home.path(), None, true);
        posture.managed_warning = Some("upgrade Codex".to_owned());

        let [current, _] = summaries(&posture);

        assert_eq!(
            current,
            "This machine is correctly set up, except for the Codex hook.\nupgrade Codex, then \
             run `ggshield machine doctor --verify codex`."
        );
    }

    /// GIVEN what the status file of an agent records
    /// WHEN its activity is described an hour after the hook last ran
    /// THEN a failed run fails the check with its error, and anything else passes.
    #[parameterized(
        no_file = { None, None, None, None, true, "no data" },
        configured = { Some(0), None, None, None, true, "configured, never ran" },
        never_scanned = { None, Some(0), None, Some("failed"), false, "runs but never scanned: boom" },
        ran = { None, Some(0), None, Some("skipped"), true, "ran 1h ago, nothing to scan yet" },
        scanned = { None, Some(0), Some(3540), Some("scanned"), true, "last scan 1m ago" },
    )]
    fn the_activity_of_a_hook(
        configured_at: Option<i64>,
        last_run: Option<i64>,
        last_scan: Option<i64>,
        last_outcome: Option<&str>,
        expected_ok: bool,
        expected: &str,
    ) {
        let status = HookStatus {
            configured_at,
            last_run,
            last_scan,
            last_outcome: last_outcome.map(str::to_owned),
            last_error: Some("boom".to_owned()),
        };
        let file = if configured_at.is_some() || last_run.is_some() {
            Some(&status)
        } else {
            None
        };

        let activity = describe_activity(file, 3600);

        assert_eq!(
            activity,
            Activity {
                scans: expected_ok,
                line: expected.to_owned()
            }
        );
    }

    /// GIVEN durations around each unit
    /// WHEN they are written as how long ago
    /// THEN each takes the largest unit below its limit.
    #[parameterized(
        seconds = { 59, "just now" },
        minutes = { 3599, "59m ago" },
        hours = { 47 * 3600, "47h ago" },
        days = { 48 * 3600, "2d ago" },
    )]
    fn how_long_ago(seconds: i64, expected: &str) {
        assert_eq!(ago(seconds), expected);
    }
}
