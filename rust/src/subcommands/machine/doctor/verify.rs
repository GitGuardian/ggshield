//! `ggshield machine doctor --verify`: proves that the agent the person uses runs
//! the hook.
//!
//! doctor writes a pending check with a one-time code to the cache directory, and
//! asks the person to send the code to the agent. After a fresh scan of a
//! document that holds the code, sent by the expected agent on an expected
//! event, the hook writes a receipt, which doctor waits for.

use std::env::current_dir;
use std::fs::remove_file;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::{Local, TimeZone};
use gg_fs::locations::{Dir, Locations};
use gg_fs::temp::TempFile;
use gg_fs::{
    FileLock, ReadOptions, Trust, WriteOptions, find_executable, read_to_string_with, write_with,
};
use serde_json::{Value, from_str, json, to_string};
use wait_timeout::ChildExt;

use crate::ai_agent::{
    Agent, PENDING_CHECK_FILENAME, PendingCheck, RECEIPT_FILENAME, VerifyReceipt,
};
use crate::ai_discovery::python_text::python_str;
use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::machine_users::Privilege;
use crate::output::{Output, styled};
use crate::subcommands::machine::doctor::{FAILED, PASSED, WARNING, random_hex};
use crate::utils::interrupt::CatchInterrupt;
use crate::utils::now;

/// The lock that lets one check run at a time on the machine, in the cache
/// directory.
const LOCK_FILENAME: &str = "ai_hook_verify.lock";

/// How often the receipt is looked for.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// The events of a prompt.
const PROMPT_EVENTS: [&str; 1] = ["user_prompt"];

/// The events of a tool that reads a file. The hook of Mistral Vibe runs on its
/// tools only, so the code reaches it in a file that the agent reads.
const READ_EVENTS: [&str; 2] = ["pre_tool_use", "post_tool_use"];

/// How long `codex app-server` may take to list the hooks.
const CODEX_TRUST_TIMEOUT: Duration = Duration::from_secs(10);

/// The trust states in which Codex runs a hook. It skips the hook in the others
/// until the person trusts it in `/hooks`.
const CODEX_TRUSTED: [&str; 2] = ["trusted", "managed"];

/// Waits up to `timeout` seconds for the hook of `agent` to scan a code that
/// the person sends, and shows the result. Exits with `ExitCode::CheckFailure`
/// unless the hook did.
pub fn run(agent: Agent, timeout: u64, output: &Output) -> Result<ExitCode, Error> {
    let fail = styled("✗", FAILED);
    let name = agent.display_name();
    if Privilege::current() == Privilege::Root {
        // The hook runs as the user and trusts the files of that user only.
        output.text(&format!(
            "{fail} Run --verify as the user who runs {name}, not as root: the hook looks for the \
             code in that user's cache folder."
        ))?;
        return Ok(ExitCode::CheckFailure);
    }
    let code = format!("ggshield-check-{}", random_hex(4)?);
    let cache_dir = Locations::current().dir(Dir::Cache)?;
    let pending_path = cache_dir.join(PENDING_CHECK_FILENAME);
    let unwritable = format!(
        "{fail} Could not write {}: check that ggshield's cache folder is writable.",
        pending_path.display()
    );
    // Held for the whole run: one check at a time, and the system releases it
    // when the process dies, so a killed run never blocks the next one.
    let _lock = match FileLock::lock(cache_dir.join(LOCK_FILENAME), Duration::ZERO) {
        Ok(lock) => lock,
        Err(error) if matches!(error.cause(), gg_fs::Cause::Timeout(_)) => {
            output.text(&format!(
                "{fail} Another --verify check is already running on this machine. Wait for it \
                 to finish, then try again."
            ))?;
            return Ok(ExitCode::CheckFailure);
        }
        Err(_) => {
            output.text(&unwritable)?;
            return Ok(ExitCode::CheckFailure);
        }
    };
    if agent == Agent::Codex {
        // Before the check is pending, so that the time Codex takes to answer does
        // not count against the timeout.
        output.text(&codex_trust_report())?;
    }
    let files = CheckFiles {
        pending: pending_path,
        receipt: cache_dir.join(RECEIPT_FILENAME),
    };
    // The receipt is removed and the file written first: a hook may act as soon as
    // the check is pending.
    let _ = remove_file(&files.receipt);
    let code_file = if agent == Agent::Vibe {
        let Some(file) = code_file(&code) else {
            output.text(&unwritable)?;
            return Ok(ExitCode::CheckFailure);
        };
        Some(file)
    } else {
        None
    };
    let check = PendingCheck {
        code,
        agent: agent.name().to_owned(),
        events: if code_file.is_some() {
            READ_EVENTS.map(str::to_owned).to_vec()
        } else {
            PROMPT_EVENTS.map(str::to_owned).to_vec()
        },
        expires_at: now() + timeout as f64,
    };
    if !files.write_pending(&check) {
        output.text(&unwritable)?;
        return Ok(ExitCode::CheckFailure);
    }

    let (message, scanned) = match &code_file {
        Some(file) => (format!("Read the file {}", file.path().display()), "file"),
        None => (check.code.clone(), "message"),
    };
    let target = if agent == Agent::Junie {
        format!("{name} in its interactive terminal (prompts sent in batch mode are not scanned)")
    } else {
        name.to_owned()
    };
    output.text(&format!("Open {target} in your usual project and send:\n"))?;
    output.text(&format!("    {message}\n"))?;
    output.text(&format!(
        "Waiting for {name} to run the ggshield hook... ({})",
        duration(timeout)
    ))?;

    let Some(receipt) = files.wait_for_receipt(&check.code, Duration::from_secs(timeout))? else {
        output.text(&timeout_report(agent, timeout))?;
        return Ok(ExitCode::CheckFailure);
    };
    let ok = styled("✓", PASSED);
    let at = Local.timestamp_opt(receipt.time, 0).single().map_or_else(
        || receipt.time.to_string(),
        |at| at.format("%H:%M:%S").to_string(),
    );
    output.text(&format!(
        "{ok} {name} ran the ggshield hook at {at} ({} event)\n{ok} GitGuardian scanned the \
         {scanned}",
        receipt.event
    ))?;
    Ok(ExitCode::Success)
}

/// Why the hook of `agent` may not have scanned the code within `timeout`
/// seconds. Grok skips the hook in a folder it does not trust, so its cause comes
/// with the way to trust one.
fn timeout_report(agent: Agent, timeout: u64) -> String {
    let name = agent.display_name();
    let trust = match agent {
        Agent::Grok => agent.post_install_warning(),
        _ => None,
    }
    .map(|warning| format!(". {warning}"))
    .unwrap_or_default();
    format!(
        "{} No matching hook scan within {}.\n  Most likely:\n  - {name} has not approved or \
         trusted the ggshield hook{trust}\n  - hooks are disabled in this project\n  - {name} \
         runs elsewhere (a container, over SSH)",
        styled("✗", FAILED),
        duration(timeout)
    )
}

/// The files of a check in the cache directory. They are removed when the check
/// ends, however it ends.
struct CheckFiles {
    pending: PathBuf,
    receipt: PathBuf,
}

impl CheckFiles {
    /// Writes `check`, readable by the user only, and reads it back. Returns
    /// whether the hook can read it.
    fn write_pending(&self, check: &PendingCheck) -> bool {
        let Ok(text) = to_string(check) else {
            return false;
        };
        write_with(&self.pending, text, &WriteOptions::private()).is_ok()
            && read_private(&self.pending).is_some()
    }

    /// The receipt, if it is the one of `code`.
    fn read_receipt(&self, code: &str) -> Option<VerifyReceipt> {
        read_private(&self.receipt)
            .and_then(|text| from_str::<VerifyReceipt>(&text).ok())
            .filter(|receipt| receipt.code == code)
    }

    /// Waits up to `timeout` for the receipt of `code`. Ctrl-C ends the wait
    /// with `Cause::Aborted`, so that the files are still removed.
    fn wait_for_receipt(
        &self,
        code: &str,
        timeout: Duration,
    ) -> Result<Option<VerifyReceipt>, Error> {
        let deadline = Instant::now() + timeout;
        let catcher = CatchInterrupt::new();
        loop {
            if catcher.interrupted() {
                return Err(Cause::Aborted.into());
            }
            let receipt = self.read_receipt(code);
            if receipt.is_some() {
                return Ok(receipt);
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }
}

impl Drop for CheckFiles {
    fn drop(&mut self) {
        let _ = remove_file(&self.pending);
        let _ = remove_file(&self.receipt);
    }
}

/// A temporary file that holds `code`, for an agent whose hook runs on the tools
/// that read files, or `None` when it cannot be written.
fn code_file(code: &str) -> Option<TempFile> {
    let mut file = TempFile::new("ggshield-verify-").ok()?;
    writeln!(file, "{code}").ok()?;
    Some(file)
}

/// The text of the file at `path` if it is a file of the user only, as the hook
/// writes and reads the files of a check.
fn read_private(path: &Path) -> Option<String> {
    let options = ReadOptions {
        trust: Trust::Caller,
        ..ReadOptions::default()
    };
    read_to_string_with(path, &options).ok()
}

/// `seconds` in minutes when they make whole minutes, such as `5 min`, else in
/// seconds, such as `90 s`.
fn duration(seconds: u64) -> String {
    if seconds.is_multiple_of(60) {
        format!("{} min", seconds / 60)
    } else {
        format!("{seconds} s")
    }
}

/// The ggshield hooks that Codex lists, and the problems it reports.
#[derive(Debug, PartialEq, Eq)]
struct CodexHooks {
    handlers: Vec<CodexHook>,
    problems: Vec<String>,
}

/// One ggshield hook that Codex lists.
#[derive(Debug, PartialEq, Eq)]
struct CodexHook {
    event: String,
    /// The trust state, or `disabled` for a hook turned off in `/hooks`.
    trust: String,
}

/// Whether Codex trusts the ggshield hook in the current directory, as a line,
/// with the problems that Codex reports when it lists no hook.
fn codex_trust_report() -> String {
    let current_dir = current_dir().unwrap_or_default();
    match codex_hook_trust() {
        Err(error) => format!(
            "{} Could not ask Codex whether it trusts the ggshield hook: {error}",
            styled("-", WARNING)
        ),
        Ok(CodexHooks { handlers, problems }) if handlers.is_empty() => {
            let mut text = format!(
                "{} Codex lists no ggshield hook for {}",
                styled("-", WARNING),
                current_dir.display()
            );
            for problem in problems {
                text += &format!("\n    {problem}");
            }
            text
        }
        Ok(CodexHooks { handlers, .. }) => {
            let untrusted: Vec<String> = handlers
                .iter()
                .filter(|hook| !CODEX_TRUSTED.contains(&hook.trust.as_str()))
                .map(|hook| format!("{} ({})", hook.event, hook.trust))
                .collect();
            if !untrusted.is_empty() {
                format!(
                    "{} Codex skips the ggshield hook: {}. Open Codex and type /hooks to review it.",
                    styled("✗", FAILED),
                    untrusted.join(", ")
                )
            } else if handlers.iter().all(|hook| hook.trust == "managed") {
                format!(
                    "{} Codex trusts the ggshield hook: it is managed by policy, so no user review \
                     is needed",
                    styled("✓", PASSED)
                )
            } else {
                format!("{} Codex trusts the ggshield hook", styled("✓", PASSED))
            }
        }
    }
}

/// The trust state of each ggshield hook that Codex lists for the current
/// directory, with the problems it reports. The error is a Codex that cannot be
/// run or gives no answer.
fn codex_hook_trust() -> Result<CodexHooks, String> {
    let codex = find_executable("codex").map_err(|_| "codex is not on the PATH".to_owned())?;
    let mut child = Command::new(codex)
        .arg("app-server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| error.to_string())?;
    let reply = match (child.stdin.take(), child.stdout.take()) {
        (Some(mut stdin), Some(stdout)) => {
            let reply = ask_hook_list(&mut stdin, stdout);
            // Closing stdin lets Codex exit. It is ended if it does not.
            drop(stdin);
            reply
        }
        _ => None,
    };
    if !matches!(child.wait_timeout(Duration::from_secs(2)), Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
    let reply = reply.ok_or_else(|| "`codex app-server` did not answer".to_owned())?;
    if let Some(error) = reply.get("error") {
        return Err(match error {
            Value::Object(error) => python_str(error.get("message").unwrap_or(&Value::Null)),
            error => python_str(error),
        });
    }
    parse_hook_list(&reply)
        .map_err(|missing| format!("unexpected answer from `codex app-server`: {missing}"))
}

/// Sends the requests that list the hooks to `stdin`, and returns the answer to
/// the last one from `stdout`, or `None` when none comes in time. Codex exits
/// without answering when its stdin closes, so the caller keeps stdin open until
/// the answer.
fn ask_hook_list(stdin: &mut ChildStdin, stdout: ChildStdout) -> Option<Value> {
    let requests = [
        json!({
            "id": 1,
            "method": "initialize",
            "params": {"clientInfo": {"name": "ggshield", "version": env!("GGSHIELD_VERSION")}},
        }),
        json!({"method": "initialized"}),
        json!({"id": 2, "method": "hooks/list", "params": {"cwds": []}}),
    ];
    for request in requests {
        writeln!(stdin, "{request}").ok()?;
    }
    stdin.flush().ok()?;
    let (sender, receiver) = mpsc::channel();
    // A thread, because a child of a launcher can keep stdout open after Codex
    // is ended: the thread is then left behind instead of blocking doctor.
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                return;
            };
            let Ok(message) = from_str::<Value>(&line) else {
                continue;
            };
            if message.get("id") == Some(&json!(2)) && message.get("method").is_none() {
                let _ = sender.send(message);
                return;
            }
        }
    });
    receiver.recv_timeout(CODEX_TRUST_TIMEOUT).ok()
}

/// The ggshield hooks and the problems of the answer of `hooks/list`. The error
/// names the part of the answer that is missing, such as `'trustStatus'`.
fn parse_hook_list(reply: &Value) -> Result<CodexHooks, String> {
    let entries = list(field(field(reply, "result")?, "data")?, "data")?;
    let mut handlers = Vec::new();
    let mut problems = Vec::new();
    for entry in entries {
        for hook in list(field(entry, "hooks")?, "hooks")? {
            if !hook.is_object() {
                return Err("'hooks' entry is not an object".to_owned());
            }
            let command = python_str(hook.get("command").unwrap_or(&Value::Null));
            if !command.contains("ggshield") {
                continue;
            }
            let trust = if hook.get("enabled") == Some(&Value::Bool(false)) {
                "disabled".to_owned()
            } else {
                python_str(field(hook, "trustStatus")?)
            };
            handlers.push(CodexHook {
                event: python_str(field(hook, "eventName")?),
                trust,
            });
        }
        if let Some(warnings) = entry.get("warnings").and_then(Value::as_array) {
            for warning in warnings {
                problems.push(python_str(warning));
            }
        }
        if let Some(errors) = entry.get("errors").and_then(Value::as_array) {
            for error in errors {
                problems.push(python_str(error.get("message").unwrap_or(error)));
            }
        }
    }
    Ok(CodexHooks { handlers, problems })
}

/// The field `key` of `value`. The error names the key, as Python's `KeyError`
/// does.
fn field<'reply>(value: &'reply Value, key: &str) -> Result<&'reply Value, String> {
    value.get(key).ok_or_else(|| format!("'{key}'"))
}

/// `value`, the field `key`, as a list.
fn list<'reply>(value: &'reply Value, key: &str) -> Result<&'reply Vec<Value>, String> {
    value
        .as_array()
        .ok_or_else(|| format!("'{key}' is not a list"))
}

#[cfg(test)]
mod tests {
    use anstream::adapter::strip_str;
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;

    /// GIVEN timeouts in whole minutes and not
    /// WHEN they are shown
    /// THEN whole minutes are shown in minutes, the others in seconds.
    #[parameterized(
        minutes = { 300, "5 min" },
        seconds = { 90, "90 s" },
        one_second = { 1, "1 s" },
    )]
    fn a_duration_in_minutes_or_seconds(seconds: u64, expected: &str) {
        assert_eq!(duration(seconds), expected);
    }

    /// GIVEN Grok, which skips the hook in a folder it does not trust, and an
    /// agent without a trust step of its own
    /// WHEN no scan came in time
    /// THEN Grok's cause tells how to trust the folder, and the other's does not.
    #[parameterized(
        grok = {
            Agent::Grok,
            "✗ No matching hook scan within 5 min.\n  Most likely:\n  - Grok Build CLI has not \
             approved or trusted the ggshield hook. Grok runs your own hooks only in folders you \
             trust, so trust each project when Grok asks, or run /hooks-trust in it. Headless \
             runs (grok -p) trust the folder for these hooks.\n  - hooks are disabled in this \
             project\n  - Grok Build CLI runs elsewhere (a container, over SSH)"
        },
        claude_code = {
            Agent::ClaudeCode,
            "✗ No matching hook scan within 5 min.\n  Most likely:\n  - Claude Code has not \
             approved or trusted the ggshield hook\n  - hooks are disabled in this project\n  - \
             Claude Code runs elsewhere (a container, over SSH)"
        },
    )]
    fn a_timeout_tells_how_to_trust_the_hook(agent: Agent, expected: &str) {
        assert_eq!(strip_str(&timeout_report(agent, 300)).to_string(), expected);
    }

    /// GIVEN a pending check for Grok
    /// WHEN the receipt of another code is there, then the receipt of its code
    /// THEN only the second is read.
    #[test]
    fn only_the_receipt_of_the_code_is_read() {
        let folder = tempdir().expect("tempdir");
        let files = CheckFiles {
            pending: folder.path().join(PENDING_CHECK_FILENAME),
            receipt: folder.path().join(RECEIPT_FILENAME),
        };
        let receipt = |code: &str| VerifyReceipt {
            code: code.to_owned(),
            agent: "grok".to_owned(),
            event: "user_prompt".to_owned(),
            time: 0,
        };
        let read_back = |receipt: &VerifyReceipt| {
            let text = to_string(receipt).expect("JSON");
            write_with(&files.receipt, text, &WriteOptions::private()).expect("the receipt");
            files.read_receipt("ggshield-check-0011aabb")
        };

        assert_eq!(read_back(&receipt("ggshield-check-ffffffff")), None);
        let awaited = receipt("ggshield-check-0011aabb");
        assert_eq!(read_back(&awaited), Some(awaited));
    }

    /// GIVEN an answer of `hooks/list` with ggshield hooks, one turned off, a hook
    /// of another tool, a warning and an error
    /// WHEN it is parsed
    /// THEN the ggshield hooks come with their state, `disabled` when turned off,
    /// and the warning and the message of the error are the problems.
    #[test]
    fn the_ggshield_hooks_of_codex_are_read() {
        let reply = json!({"id": 2, "result": {"data": [{
            "hooks": [
                {"eventName": "PreToolUse", "command": "/bin/ggshield secret scan ai-hook", "trustStatus": "trusted"},
                {"eventName": "Stop", "command": "/bin/ggshield secret scan ai-hook", "trustStatus": "trusted", "enabled": false},
                {"eventName": "Stop", "command": "other", "trustStatus": "untrusted"},
            ],
            "warnings": ["a warning"],
            "errors": [{"message": "an error"}],
        }]}});

        let hooks = parse_hook_list(&reply).expect("the layout of hooks/list");

        let hook = |event: &str, trust: &str| CodexHook {
            event: event.to_owned(),
            trust: trust.to_owned(),
        };
        assert_eq!(
            hooks.handlers,
            [hook("PreToolUse", "trusted"), hook("Stop", "disabled")]
        );
        assert_eq!(hooks.problems, ["a warning", "an error"]);
    }

    /// GIVEN an answer of `hooks/list` without its data
    /// WHEN it is parsed
    /// THEN it is not read, and the error names the missing key.
    #[test]
    fn an_answer_without_data_is_not_read() {
        assert_eq!(
            parse_hook_list(&json!({"id": 2, "result": {}})),
            Err("'data'".to_owned())
        );
    }
}
