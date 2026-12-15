"""`ggshield machine doctor --probe`: run an agent's installed hook once, without the agent.

doctor runs the exact command from the agent's settings with a harmless event and
GGSHIELD_AI_HOOK_PROBE set. The hook then skips the replay and the verdict cache,
sends no agent-origin marker, and reports each step on stderr, one
`ggshield-probe: {json}` line per step. rust/src/subcommands/secret/scan/ai_hook/probe.rs
reports the same lines.
"""

import json
import os
import secrets
import signal
import subprocess
import sys
import tempfile
from typing import Any, Dict, Optional, Tuple

import click

from ggshield.core.dirs import get_user_home_dir
from ggshield.utils.os import is_root

from .agents import AGENTS
from .installation import are_hooks_installed_globally


PROBE_ENV_VAR = "GGSHIELD_AI_HOOK_PROBE"
REPORT_PREFIX = "ggshield-probe:"
TIMEOUT_SECONDS = 60

_SESSION_ID = "ggshield-doctor-probe"
_PROMPT = "ggshield machine doctor: checking the AI hook can scan."


def report_step(step: str, **fields: str) -> None:
    """Under `machine doctor --probe`, tell doctor the hook reached `step`."""
    probe = os.environ.get(PROBE_ENV_VAR)
    if probe:
        line = json.dumps({"id": probe, "step": step, **fields})
        print(f"{REPORT_PREFIX} {line}", file=sys.stderr)


def is_probing() -> bool:
    return bool(os.environ.get(PROBE_ENV_VAR))


def probe_event(agent_name: str, cwd: str) -> Dict[str, Any]:
    """A prompt in `agent_name`'s own hook format, detected as that agent.

    Only the native hook serves Junie and Kiro. Vibe is hooked on tools only: its
    event is a shell command, scanned, never run.
    """
    prompt = {"hook_event_name": "UserPromptSubmit", "prompt": _PROMPT, "cwd": cwd}
    session = {"session_id": _SESSION_ID}
    events: Dict[str, Dict[str, Any]] = {
        "claude-code": {
            **prompt,
            **session,
            "transcript_path": f"{_SESSION_ID}/claude-code.jsonl",
        },
        "codex": {**prompt, **session, "turn_id": _SESSION_ID},
        "copilot": {
            **prompt,
            **session,
            "hook_event_name": "UserPromptSubmitted",
            "timestamp": 0,
        },
        "cursor": {
            "hook_event_name": "beforeSubmitPrompt",
            "prompt": _PROMPT,
            "conversation_id": _SESSION_ID,
            "cursor_version": "ggshield-doctor-probe",
            "workspace_roots": [cwd],
        },
        "vscode": {
            **prompt,
            **session,
            "transcript_path": f"{_SESSION_ID}/GitHub.copilot-chat/probe.json",
        },
        "junie": {**prompt, **session, "project_path": cwd},
        "kiro": {**prompt, "hook_event_name": "userPromptSubmit"},
        "vibe": {
            **session,
            "hook_event_name": "pre_tool",
            "cwd": cwd,
            "tool_name": "bash",
            "tool_input": {"command": f"echo '{_PROMPT}'"},
        },
    }
    return events[agent_name]


def _read_report(stderr: str, probe: str) -> Dict[str, Dict[str, Any]]:
    """The fields of each step this probe's hook reported, by step name."""
    steps: Dict[str, Dict[str, Any]] = {}
    for line in stderr.splitlines():
        if not line.startswith(REPORT_PREFIX):
            continue
        try:
            entry = json.loads(line[len(REPORT_PREFIX) :])
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("id") == probe:
            steps[str(entry.get("step"))] = entry
    return steps


def _run_hook(command: str, agent_name: str, probe: str) -> Tuple[str, Optional[int]]:
    """Run `command` as the agent would, from a temporary folder. Returns its
    stderr and exit code, None when it timed out."""
    with tempfile.TemporaryDirectory() as cwd:
        event = json.dumps(probe_event(agent_name, cwd))
        # Its own process group, so a timeout kills the hook and not only the
        # shell: the pipes stay open until the hook itself exits.
        proc = subprocess.Popen(
            command,
            shell=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=cwd,
            env={**os.environ, PROBE_ENV_VAR: probe},
            start_new_session=os.name != "nt",
        )
        try:
            _stdout, stderr = proc.communicate(event, timeout=TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    check=False,
                )
            else:
                os.killpg(proc.pid, signal.SIGKILL)
            _stdout, stderr = proc.communicate()
            return stderr, None
        return stderr, proc.returncode


def run_probe(agent_name: str) -> int:
    """Run the hook of `agent_name` once and print each step. Returns the exit code."""
    agent = AGENTS[agent_name]
    fail = click.style("✗", fg="red")
    ok = click.style("✓", fg="green")
    if is_root():
        click.echo(
            "Running as root: this probes root's own hook and token. Run it as each"
            " user to check theirs: root cannot read a user's login Keychain.\n"
        )
    _installed, command = are_hooks_installed_globally(agent_name)
    if not command:
        click.echo(
            f"{fail} No ggshield hook in {agent.display_name}'s settings"
            f" ({get_user_home_dir() / agent.settings_path('global')}).\n"
            "      ↳ fix: run `ggshield machine setup`"
        )
        return 1

    click.echo(f"Probing the {agent.display_name} hook: {command}\n")
    probe = secrets.token_hex(4)
    stderr, exit_code = _run_hook(command, agent_name, probe)
    steps = _read_report(stderr, probe)

    if exit_code is None:
        failure = f"no answer within {TIMEOUT_SECONDS} s"
    elif "failed" in steps:
        failure = str(steps["failed"].get("error", ""))
    elif steps:
        failure = f"stopped with exit code {exit_code}"
    elif exit_code:
        last = stderr.strip().splitlines()[-1:] or ["no output"]
        failure = f"failed with exit code {exit_code}: {last[0]}"
    else:
        failure = (
            "the hook ran but reported no step: a ggshield without --probe support."
            " Run `ggshield machine setup` to repoint it."
        )

    started = steps.get("started", {})
    rows = [
        (
            "Hook started",
            "started" in steps,
            f"{started.get('implementation')} hook, ggshield {started.get('version')}",
        ),
        (
            "Token read",
            "token" in steps,
            f"from {steps.get('token', {}).get('source')}",
        ),
        # The hook's own error says whether the API answered (an auth or quota
        # error) or was never reached (network, TLS, proxy).
        ("GitGuardian API reached and scanned the test event", "scanned" in steps, ""),
    ]
    for name, reached, detail in rows:
        if reached:
            click.echo(f"  {ok} {name}" + (f": {detail}" if detail else ""))
        else:
            click.echo(f"  {fail} {name}: {failure}")
            break

    click.echo(
        f"\nThis proves the hook can scan from this shell, not that"
        f" {agent.display_name} runs it, and {agent.display_name} may run it with"
        " another PATH or proxy."
    )
    return 0 if "scanned" in steps else 1
