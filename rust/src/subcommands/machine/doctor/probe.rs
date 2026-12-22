//! `ggshield machine doctor --probe`: runs the installed hook of an agent once,
//! without the agent, and shows how far it got.
//!
//! The command of the settings of the agent runs through the shell, from a
//! temporary folder, with a harmless prompt in the format of the agent and
//! `PROBE_ENV_VAR` set. The hook then skips the replay and the verdict cache,
//! and reports each step it reaches on stderr.

use std::collections::HashMap;
#[cfg(windows)]
use std::env::var_os;
use std::io::{self, Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use gg_fs::locations::{Dir, Locations};
use gg_fs::temp::TempDir;
use serde_json::{Map, Value, from_str, json};
use wait_timeout::ChildExt;

use crate::ai_agent::{Agent, PROBE_ENV_VAR, PROBE_REPORT_PREFIX, hook_command};
use crate::ai_discovery::python_text::python_str;
use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::machine_users::Privilege;
use crate::output::{Output, styled};
use crate::subcommands::machine::doctor::{FAILED, PASSED, random_hex};

/// How long the hook may run.
const TIMEOUT_SECONDS: u64 = 60;

/// How long the output of the hook may still take to arrive once it is ended.
const KILL_GRACE: Duration = Duration::from_secs(1);

/// The session of the test prompt.
const SESSION_ID: &str = "ggshield-doctor-probe";

/// The test prompt.
const PROMPT: &str = "ggshield machine doctor: checking the AI hook can scan.";

/// Runs the hook of `agent` once and shows each step it reached. Exits with
/// `ExitCode::CheckFailure` unless the hook scanned the prompt.
pub fn run(agent: Agent, output: &Output) -> Result<ExitCode, Error> {
    let fail = styled("✗", FAILED);
    let ok = styled("✓", PASSED);
    let name = agent.display_name();
    if Privilege::current() == Privilege::Root {
        output.text(
            "Running as root: this probes root's own hook and token. Run it as each user to \
             check theirs: root cannot read a user's login Keychain.\n",
        )?;
    }
    let home = Locations::current().dir(Dir::Home)?;
    let Some(command) = agent
        .hook_file_status(&home, hook_command().ok().as_ref())
        .command
    else {
        output.text(&format!(
            "{fail} No ggshield hook in {name}'s settings ({}).\n      ↳ fix: run `ggshield \
             machine setup`",
            agent.global_settings_path(&home).display()
        ))?;
        return Ok(ExitCode::CheckFailure);
    };

    output.text(&format!("Probing the {name} hook: {command}\n"))?;
    let id = random_hex(4)?;
    let run = run_hook(&command, agent, &id).map_err(|error| {
        Error::from(Cause::Failed(Box::new(error))).context("The hook could not run.")
    })?;
    let steps = read_report(&run.stderr, &id);

    let failure = match (run.exit_code, steps.get("failed")) {
        (None, _) => format!("no answer within {TIMEOUT_SECONDS} s"),
        (Some(_), Some(failed)) => failed.get("error").map(python_str).unwrap_or_default(),
        (Some(code), None) if !steps.is_empty() => format!("stopped with exit code {code}"),
        (Some(0), None) => "the hook ran but reported no step: a ggshield without --probe \
                            support. Run `ggshield machine setup` to repoint it."
            .to_owned(),
        (Some(code), None) => {
            let last = run.stderr.trim().lines().last().unwrap_or("no output");
            format!("failed with exit code {code}: {last}")
        }
    };
    // A missing field prints as `None`, as in Python.
    let field = |step: &str, key: &str| {
        python_str(
            steps
                .get(step)
                .and_then(|fields| fields.get(key))
                .unwrap_or(&Value::Null),
        )
    };
    let rows = [
        (
            "Hook started",
            "started",
            format!(
                "{} hook, ggshield {}",
                field("started", "implementation"),
                field("started", "version")
            ),
        ),
        (
            "Token read",
            "token",
            format!("from {}", field("token", "source")),
        ),
        // The error of the hook says whether the API answered, as for a rejected
        // token, or was never reached, as for a proxy.
        (
            "GitGuardian API reached and scanned the test event",
            "scanned",
            String::new(),
        ),
    ];
    let mut lines = Vec::new();
    for (row, step, detail) in rows {
        if !steps.contains_key(step) {
            lines.push(format!("  {fail} {row}: {failure}"));
            break;
        }
        if detail.is_empty() {
            lines.push(format!("  {ok} {row}"));
        } else {
            lines.push(format!("  {ok} {row}: {detail}"));
        }
    }
    output.text(&lines.join("\n"))?;
    output.text(&format!(
        "\nThis proves the hook can scan from this shell, not that {name} runs it, and {name} \
         may run it with another PATH or proxy."
    ))?;
    Ok(if steps.contains_key("scanned") {
        ExitCode::Success
    } else {
        ExitCode::CheckFailure
    })
}

/// The test prompt in the hook format of `agent`, sent from `cwd`, so that the
/// hook detects the agent. Vibe is hooked on its tools only: its event is a
/// shell command, which the hook scans and never runs.
fn probe_event(agent: Agent, cwd: &str) -> Value {
    let prompt = json!({"hook_event_name": "UserPromptSubmit", "prompt": PROMPT, "cwd": cwd});
    let with = |extra: Value| {
        let mut event = prompt.clone();
        if let (Value::Object(event), Value::Object(extra)) = (&mut event, extra) {
            event.insert("session_id".to_owned(), SESSION_ID.into());
            event.extend(extra);
        }
        event
    };
    match agent {
        Agent::ClaudeCode => {
            with(json!({"transcript_path": format!("{SESSION_ID}/claude-code.jsonl")}))
        }
        Agent::Codex => with(json!({"turn_id": SESSION_ID})),
        Agent::Copilot => with(json!({"hook_event_name": "UserPromptSubmitted", "timestamp": 0})),
        Agent::Cursor => json!({
            "hook_event_name": "beforeSubmitPrompt",
            "prompt": PROMPT,
            "conversation_id": SESSION_ID,
            "cursor_version": "ggshield-doctor-probe",
            "workspace_roots": [cwd],
        }),
        Agent::Vscode => with(json!({
            "transcript_path": format!("{SESSION_ID}/GitHub.copilot-chat/probe.json"),
        })),
        // Grok writes each key twice: in its own camelCase, with a snake_case
        // event name, and under the name Claude Code gives it.
        Agent::Grok => with(json!({
            "hookEventName": "user_prompt_submit",
            "sessionId": SESSION_ID,
            "workspaceRoot": cwd,
        })),
        Agent::Junie => with(json!({"project_path": cwd})),
        Agent::Kiro => {
            let mut event = prompt;
            event["hook_event_name"] = "userPromptSubmit".into();
            event
        }
        Agent::Vibe => json!({
            "session_id": SESSION_ID,
            "hook_event_name": "pre_tool",
            "cwd": cwd,
            "tool_name": "bash",
            "tool_input": {"command": format!("echo '{PROMPT}'")},
        }),
    }
}

/// The fields of each step that the hook of the probe `id` reported in
/// `stderr`, by step.
fn read_report(stderr: &str, id: &str) -> HashMap<String, Map<String, Value>> {
    let mut steps = HashMap::new();
    for line in stderr.lines() {
        let Some(report) = line.strip_prefix(PROBE_REPORT_PREFIX) else {
            continue;
        };
        let Ok(Value::Object(fields)) = from_str::<Value>(report) else {
            continue;
        };
        if fields.get("id").and_then(Value::as_str) == Some(id) {
            steps.insert(
                python_str(fields.get("step").unwrap_or(&Value::Null)),
                fields,
            );
        }
    }
    steps
}

/// What a run of the hook gave.
struct HookRun {
    stderr: String,
    /// `None` when the hook ran out of time.
    exit_code: Option<i32>,
}

/// Runs `command` through the shell as `agent` would, from a temporary folder,
/// with the test prompt on stdin. The hook runs in a process group of its own,
/// so that a timeout ends the hook and not only the shell.
fn run_hook(command: &str, agent: Agent, id: &str) -> io::Result<HookRun> {
    let folder = TempDir::new("ggshield-probe-").map_err(io::Error::other)?;
    let event = probe_event(agent, &folder.path().to_string_lossy()).to_string();
    let mut child = shell(command)
        .current_dir(folder.path())
        .env(PROBE_ENV_VAR, id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdin = child.stdin.take();
    let writer = thread::spawn(move || {
        if let Some(mut stdin) = stdin {
            // A hook that exits without reading closes the pipe: not an error.
            let _ = stdin.write_all(event.as_bytes());
        }
    });
    // Each output thread sends a message once its pipe is closed.
    let (closed, pipes_closed) = mpsc::channel();
    let stdout = child.stdout.take();
    let stdout_closed = closed.clone();
    thread::spawn(move || {
        if let Some(mut stdout) = stdout {
            let _ = io::copy(&mut stdout, &mut io::sink());
        }
        let _ = stdout_closed.send(());
    });
    // Read as it comes, so that the steps reached so far are known on a timeout.
    let stderr_bytes = Arc::new(Mutex::new(Vec::new()));
    let stderr = child.stderr.take();
    let received = Arc::clone(&stderr_bytes);
    thread::spawn(move || {
        if let Some(mut stderr) = stderr {
            let mut buffer = [0; 8192];
            loop {
                match stderr.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => lock(&received).extend_from_slice(&buffer[..count]),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
        let _ = closed.send(());
    });

    // One deadline for the shell and both pipes: a child of the hook can keep
    // the pipes open after the shell exits.
    let deadline = Instant::now() + Duration::from_secs(TIMEOUT_SECONDS);
    let mut status = child.wait_timeout(Duration::from_secs(TIMEOUT_SECONDS))?;
    let finished =
        status.is_some() && (0..2).all(|_| pipes_closed.recv_timeout(remaining(deadline)).is_ok());
    if !finished {
        status = None;
        end_process_group(&mut child);
        // The pipes close with the group. A process outside it can keep them
        // open: its thread is then left behind.
        let grace = Instant::now() + KILL_GRACE;
        while pipes_closed.recv_timeout(remaining(grace)).is_ok() {}
    }
    let _ = writer.join();
    let stderr = String::from_utf8_lossy(&lock(&stderr_bytes)).into_owned();
    Ok(HookRun {
        stderr,
        exit_code: status.map(exit_code),
    })
}

/// The time left until `deadline`, zero once it has passed.
fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// The bytes behind `mutex`, also when a thread panicked while it held them.
fn lock(mutex: &Mutex<Vec<u8>>) -> MutexGuard<'_, Vec<u8>> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Ends the process group of the hook, then the shell.
fn end_process_group(child: &mut Child) {
    #[cfg(unix)]
    if let Ok(pid) = i32::try_from(child.id()) {
        // SAFETY: killpg takes no pointer. The group is the one of the child. Its
        // id is not reused while the child is not waited for, or while a process
        // of the group is alive.
        unsafe {
            libc::killpg(pid, libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &child.id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// The shell command that runs `command`, as Python's `shell=True` does.
#[cfg(unix)]
fn shell(command: &str) -> Command {
    use std::os::unix::process::CommandExt;

    let mut shell = Command::new("/bin/sh");
    shell.arg("-c").arg(command).process_group(0);
    shell
}

/// The shell command that runs `command`, as Python's `shell=True` does.
#[cfg(windows)]
fn shell(command: &str) -> Command {
    use std::os::windows::process::CommandExt;

    let comspec = var_os("COMSPEC").unwrap_or_else(|| "cmd.exe".into());
    let mut shell = Command::new(comspec);
    shell.raw_arg(format!("/c \"{command}\""));
    shell
}

/// The exit code of `status`, as Python gives it: the signal that ended the
/// process, negated.
fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;

        if let Some(signal) = status.signal() {
            return -signal;
        }
    }
    status.code().unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use std::fs::read_to_string;
    use std::path::Path;

    use super::*;
    #[cfg(unix)]
    use crate::ai_agent::HookCommand;
    use crate::subcommands::machine::doctor::in_home;

    /// The exit code and the output of the probe of Grok in `home`.
    fn probe_grok(home: &Path) -> (ExitCode, String) {
        let file = home.join("output");
        let code = run(Agent::Grok, &Output::from_file_to_append(file.clone())).expect("a probe");
        (code, read_to_string(file).expect("the output"))
    }

    /// GIVEN a home without the Grok hook
    /// WHEN Grok is probed
    /// THEN the check fails, and names the settings file and the fix.
    #[test]
    fn a_missing_grok_hook_fails_the_probe() {
        let (code, output, settings) = in_home(|home| {
            let (code, output) = probe_grok(home);
            (code, output, Agent::Grok.global_settings_path(home))
        });

        assert_eq!(code, ExitCode::CheckFailure);
        let expected = format!(
            "✗ No ggshield hook in Grok Build CLI's settings ({}).\n      ↳ fix: run `ggshield \
             machine setup`",
            settings.display()
        );
        assert!(output.ends_with(&expected), "{output}");
    }

    /// GIVEN the Grok hook in the settings, with a stand-in for ggshield that
    /// reports its steps only for a prompt event of Grok
    /// WHEN Grok is probed
    /// THEN the installed command gets that event, and the check passes.
    #[cfg(unix)]
    #[test]
    fn the_probe_runs_the_installed_grok_hook() {
        const HOOK: &str = r#"#!/bin/sh
case "$(cat)" in *'"hookEventName":"user_prompt_submit"'*) ;; *) exit 3 ;; esac
for step in started token scanned; do
    echo "ggshield-probe: {\"id\": \"$GGSHIELD_AI_HOOK_PROBE\", \"step\": \"$step\"}" >&2
done
"#;
        let (code, output) = in_home(|home| {
            let ggshield = home.join("ggshield");
            // Written by a child: a script that this process holds open for
            // writing can leak into a fork of another test, and then cannot run.
            let written = Command::new("/bin/sh")
                .args(["-c", r#"printf %s "$2" > "$1" && chmod +x "$1""#, "sh"])
                .arg(&ggshield)
                .arg(HOOK)
                .status()
                .expect("sh runs");
            assert!(written.success());
            Agent::Grok
                .install_global_hooks(home, &HookCommand::new(&ggshield))
                .expect("the install succeeds");
            probe_grok(home)
        });

        assert_eq!(code, ExitCode::Success, "{output}");
        assert!(
            output.contains("✓ GitGuardian API reached and scanned the test event"),
            "{output}"
        );
    }

    /// GIVEN stderr with the steps of two probes, a line that is not a report and
    /// a report that is not JSON
    /// WHEN the steps of one probe are read
    /// THEN only its own steps are kept, by step.
    #[test]
    fn only_the_steps_of_the_probe_are_read() {
        let stderr = "warning: something\n\
            ggshield-probe: {\"id\": \"aa\", \"step\": \"started\", \"version\": \"1.0\"}\n\
            ggshield-probe: {\"id\": \"bb\", \"step\": \"token\"}\n\
            ggshield-probe: not json\n\
            ggshield-probe: {\"id\": \"aa\", \"step\": \"scanned\"}\n";

        let steps = read_report(stderr, "aa");

        let mut names: Vec<&str> = steps.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["scanned", "started"]);
        assert_eq!(steps["started"].get("version"), Some(&json!("1.0")));
    }

    /// GIVEN the agents
    /// WHEN their test prompt is built
    /// THEN each has the event name of its hook format.
    #[test]
    fn each_agent_gets_its_own_event_name() {
        let names: Vec<String> = Agent::ALL
            .iter()
            .map(|agent| python_str(&probe_event(*agent, "/tmp")["hook_event_name"]))
            .collect();

        assert_eq!(
            names,
            [
                "pre_tool",
                "beforeSubmitPrompt",
                "UserPromptSubmit",
                "UserPromptSubmit",
                "UserPromptSubmit",
                "UserPromptSubmit",
                "userPromptSubmit",
                "UserPromptSubmitted",
                "UserPromptSubmit",
            ]
        );
    }
}
