//! `ggshield machine doctor`: checks that the protections of ggshield are set up
//! on this machine. With `--probe` or `--verify`, it checks instead that the AI
//! hook of one agent runs.

mod ai_hooks;
mod auth;
mod git_hooks;
mod probe;
mod verify;

use anstyle::{AnsiColor, Style};
use clap::{ArgAction, Args, value_parser};
use getrandom::getrandom;

use crate::ai_agent::Agent;
use crate::cli::CommandInfo;
use crate::config::{Config, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::output::{Output, styled};
use crate::services::Services;
use crate::telemetry::Telemetry;

/// How long `--verify` waits for the hook by default, in seconds.
const DEFAULT_TIMEOUT_SECONDS: u64 = 300;

/// A check that passed.
const PASSED: Style = AnsiColor::Green.on_default();
/// A check that failed.
const FAILED: Style = AnsiColor::Red.on_default();
/// A check that did not run, a warning, and the label of a fix.
const WARNING: Style = AnsiColor::Yellow.on_default();

/// The options of `ggshield machine doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Instead of the checks, wait for this agent's ggshield hook to scan a
    /// one-time code you send in your usual session. Exits 0 only once it has.
    #[arg(long, value_enum, value_name = "AGENT", conflicts_with = "probe")]
    verify: Option<Agent>,
    /// Instead of the checks, run this agent's installed ggshield hook once on a
    /// test event and report each step: started, token read, API reached,
    /// scanned. The agent is not needed.
    #[arg(long, value_enum, value_name = "AGENT")]
    probe: Option<Agent>,
    /// Seconds --verify waits for the hook.
    #[arg(
        long,
        default_value_t = DEFAULT_TIMEOUT_SECONDS,
        value_parser = value_parser!(u64).range(1..)
    )]
    timeout: u64,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Runs the checks and prints them, or the `--probe` or `--verify` of an agent.
/// Exits with `ExitCode::CheckFailure` when a check failed.
pub fn run(
    args: &DoctorArgs,
    services: &Services,
    sources: &Sources,
    config: &Config,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    let output = Output::new(None);
    if let Some(agent) = args.verify {
        return verify::run(agent, args.timeout, &output);
    }
    if let Some(agent) = args.probe {
        return probe::run(agent, &output);
    }
    // First, while the process has no other thread: as root, the AI hooks of
    // each user are read in a process forked as that user.
    let ai_hooks = ai_hooks::check()?;
    let telemetry = Telemetry::new(command, config);
    let authentication = auth::check_authentication(services, config, &telemetry);
    let mut checks = vec![authentication.check, ai_hooks.hooks, ai_hooks.activity];
    checks.extend(git_hooks::check(sources)?);
    checks.extend(auth::check_scopes(authentication.scopes.as_deref()));
    output.text(&render(&checks))?;
    Ok(if checks.iter().any(Check::failed) {
        ExitCode::CheckFailure
    } else {
        ExitCode::Success
    })
}

/// `bytes` random bytes in hexadecimal.
fn random_hex(bytes: usize) -> Result<String, Error> {
    let mut random = vec![0; bytes];
    getrandom(&mut random).map_err(|_| Error::from(Cause::Internal))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Runs `test` in a temporary home without a hook, which holds the cache
/// directory.
#[cfg(test)]
fn in_home<T>(test: impl FnOnce(&std::path::Path) -> T) -> T {
    use std::env::{remove_var, set_var, var_os};

    let _guard = crate::utils::test_utils::exclusive();
    let home = tempfile::tempdir().expect("tempdir");
    let saved = ["GG_USER_HOME_DIR", "GG_CACHE_DIR", "GROK_HOME"].map(|name| (name, var_os(name)));
    // SAFETY: `exclusive` keeps the other tests that change the environment from
    // running.
    unsafe {
        set_var("GG_USER_HOME_DIR", home.path());
        set_var("GG_CACHE_DIR", home.path().join("cache"));
        remove_var("GROK_HOME");
    }
    let result = test(home.path());
    // SAFETY: as above.
    unsafe {
        for (name, value) in saved {
            match value {
                Some(value) => set_var(name, value),
                None => remove_var(name),
            }
        }
    }
    result
}

/// How a check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Passed,
    Failed,
    /// The check could not run on this machine, such as the git hooks without
    /// git. It shows its fix, and is no failure.
    Skipped,
}

impl From<bool> for Outcome {
    /// `Passed` for `true`, `Failed` for `false`.
    fn from(passed: bool) -> Self {
        if passed {
            Outcome::Passed
        } else {
            Outcome::Failed
        }
    }
}

/// One check and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Check {
    name: String,
    outcome: Outcome,
    detail: String,
    /// What to do about a check that failed or was skipped.
    fix: String,
    /// One line per item that the check covers, shown below it.
    lines: Vec<String>,
    /// What the summary says of a Codex hook that Codex may not run. It is no
    /// failure.
    notices: Vec<String>,
}

impl Check {
    /// A check that ended with `outcome`.
    fn new(name: &str, outcome: Outcome, detail: &str) -> Self {
        Self {
            name: name.to_owned(),
            outcome,
            detail: detail.to_owned(),
            fix: String::new(),
            lines: Vec::new(),
            notices: Vec::new(),
        }
    }

    /// A check that could not run, for `reason`.
    fn skipped(name: &str, reason: &str, fix: &str) -> Self {
        Self::new(name, Outcome::Skipped, &format!("skipped: {reason}")).with_fix(fix)
    }

    fn with_fix(mut self, fix: &str) -> Self {
        self.fix = fix.to_owned();
        self
    }

    fn with_lines(mut self, lines: Vec<String>) -> Self {
        self.lines = lines;
        self
    }

    fn with_notices(mut self, notices: Vec<String>) -> Self {
        self.notices = notices;
        self
    }

    fn failed(&self) -> bool {
        self.outcome == Outcome::Failed
    }
}

/// The text of `checks`: a line per check with its mark, its lines and its fix,
/// then a summary.
fn render(checks: &[Check]) -> String {
    let mut text = String::new();
    for check in checks {
        let mark = match check.outcome {
            Outcome::Passed => styled("✓", PASSED),
            Outcome::Failed => styled("✗", FAILED),
            Outcome::Skipped => styled("-", WARNING),
        };
        text += &format!("  {mark} {}", check.name);
        if !check.detail.is_empty() {
            text += &format!(" — {}", check.detail);
        }
        text += "\n";
        for line in &check.lines {
            text += &format!("      {line}\n");
        }
        if check.outcome != Outcome::Passed && !check.fix.is_empty() {
            text += &format!("      {} {}\n", styled("↳ fix:", WARNING), check.fix);
        }
    }
    let failed = checks.iter().filter(|check| check.failed()).count();
    let skipped: Vec<&str> = checks
        .iter()
        .filter(|check| check.outcome == Outcome::Skipped)
        .map(|check| check.name.as_str())
        .collect();
    let notices: Vec<&str> = checks
        .iter()
        .flat_map(|check| check.notices.iter().map(String::as_str))
        .collect();
    let mut exceptions = Vec::new();
    if !notices.is_empty() {
        exceptions.push("the Codex hook".to_owned());
    }
    if !skipped.is_empty() {
        exceptions.push(format!("the skipped checks: {}", skipped.join(", ")));
    }
    let mut summary = if failed > 0 {
        styled(
            &format!("{failed} check(s) failed — see the suggested fixes above."),
            FAILED.bold(),
        )
    } else if !exceptions.is_empty() {
        styled(
            &format!(
                "This machine is correctly set up, except for {}.",
                exceptions.join(" and ")
            ),
            WARNING.bold(),
        )
    } else {
        styled("This machine is correctly set up.", PASSED.bold())
    };
    for notice in notices {
        summary += &format!("\n{}", styled(notice, WARNING));
    }
    text + "\n" + &summary
}

#[cfg(test)]
mod tests {
    use anstream::adapter::strip_str;

    use super::*;

    /// GIVEN a passed check, a failed one with a line and a fix, and a skipped one
    /// WHEN the checks are rendered
    /// THEN each shows its mark, the fix shows under the failed and the skipped
    /// check only, and the summary counts the failure.
    #[test]
    fn checks_render_with_their_marks_lines_and_fixes() {
        let checks = [
            Check::new(
                "Authentication",
                Outcome::Passed,
                "token reaches GitGuardian",
            )
            .with_fix("unused"),
            Check::new("AI hooks", Outcome::Failed, "detail")
                .with_lines(vec!["Codex  configured".to_owned()])
                .with_fix("run setup"),
            Check::skipped("Git hooks", "no git", "install git"),
        ];

        let text = strip_str(&render(&checks)).to_string();

        assert_eq!(
            text,
            "  ✓ Authentication — token reaches GitGuardian\n\
             \x20 ✗ AI hooks — detail\n\
             \x20     Codex  configured\n\
             \x20     ↳ fix: run setup\n\
             \x20 - Git hooks — skipped: no git\n\
             \x20     ↳ fix: install git\n\
             \n\
             1 check(s) failed — see the suggested fixes above."
        );
    }

    /// GIVEN checks without a failure, with and without a skipped check
    /// WHEN the checks are rendered
    /// THEN the summary names the skipped checks, or says the machine is set up.
    #[test]
    fn the_summary_names_the_skipped_checks() {
        let passed = Check::new("Authentication", Outcome::Passed, "");
        let skipped = Check::skipped("Git hooks", "no git", "install git");

        let with_skipped = strip_str(&render(&[passed.clone(), skipped])).to_string();
        let without = strip_str(&render(&[passed])).to_string();

        assert!(
            with_skipped.ends_with(
                "\nThis machine is correctly set up, except for the skipped checks: Git hooks."
            ),
            "{with_skipped}"
        );
        assert!(
            without.ends_with("\n\nThis machine is correctly set up."),
            "{without}"
        );
    }

    /// GIVEN a notice on a passed check, next to a failed or a skipped check
    /// WHEN the checks are rendered
    /// THEN the summary still counts the failure or names the skipped check, and
    /// the notice follows it.
    #[test]
    fn a_notice_follows_the_failed_and_skipped_checks() {
        let hooks = Check::new("AI hooks", Outcome::Passed, "")
            .with_notices(vec!["review the hook".to_owned()]);
        let failed = Check::new("AI hook activity", Outcome::Failed, "");
        let skipped = Check::skipped("Git hooks", "no git", "install git");

        let with_failed = strip_str(&render(&[hooks.clone(), failed])).to_string();
        let with_skipped = strip_str(&render(&[hooks, skipped])).to_string();

        assert!(
            with_failed.contains("\n\n1 check(s) failed")
                && with_failed.ends_with("see the suggested fixes above.\nreview the hook"),
            "{with_failed}"
        );
        assert!(
            with_skipped.ends_with(
                "\n\nThis machine is correctly set up, except for the Codex hook and the skipped \
                 checks: Git hooks.\nreview the hook"
            ),
            "{with_skipped}"
        );
    }
}
