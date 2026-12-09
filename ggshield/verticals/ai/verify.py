"""`ggshield machine doctor --verify`: prove the agent in front of the user runs the hook.

doctor leaves a pending code in the cache dir. The hook, after a fresh API scan
of a document holding that code, sent by the expected agent on the expected
event, writes a receipt. rust/src/subcommands/secret/scan/ai_hook/verify.rs
writes the same receipt.
"""

import secrets
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import click
import filelock

from ggshield.core.dirs import get_cache_dir
from ggshield.utils.os import is_root

from .agents import AGENTS
from .cache import read_private_json, write_private_json
from .models import EventType, HookPayload


PENDING_FILENAME = "ai_hook_verify.json"
RECEIPT_FILENAME = "ai_hook_verify_receipt.json"
LOCK_FILENAME = "ai_hook_verify.lock"
DEFAULT_TIMEOUT_SECONDS = 300
POLL_INTERVAL_SECONDS = 1.0

PROMPT_EVENTS = ["user_prompt"]
READ_EVENTS = ["pre_tool_use", "post_tool_use"]
# ggshield hooks only Vibe's tool events, so the code reaches it through a file read.
FILE_READ_AGENTS = {"vibe"}


def event_name(event_type: EventType) -> str:
    return event_type.name.lower()


@dataclass
class PendingCheck:
    code: str
    agent: str
    events: List[str]
    expires_at: float

    def record(self, payload: HookPayload, content: str) -> None:
        """Write the receipt if this freshly scanned document is the one awaited."""
        if (
            payload.agent.name != self.agent
            or event_name(payload.event_type) not in self.events
            or self.code not in content
        ):
            return
        write_private_json(
            get_cache_dir() / RECEIPT_FILENAME,
            {
                "code": self.code,
                "agent": self.agent,
                "event": event_name(payload.event_type),
                "time": int(time.time()),
            },
        )


def load_pending() -> Optional[PendingCheck]:
    """The check doctor is waiting for, if any is still running."""
    data = read_private_json(get_cache_dir() / PENDING_FILENAME)
    try:
        check = PendingCheck(
            code=str(data["code"]),
            agent=str(data["agent"]),
            events=[str(event) for event in data["events"]],
            expires_at=float(data["expires_at"]),
        )
    except (TypeError, KeyError, ValueError):
        return None
    if not check.code or time.time() >= check.expires_at:
        return None
    return check


def _duration(seconds: int) -> str:
    return f"{seconds // 60} min" if seconds % 60 == 0 else f"{seconds} s"


def _wait_for_receipt(code: str, timeout: int) -> Optional[Dict[str, Any]]:
    deadline = time.monotonic() + timeout
    receipt_path = get_cache_dir() / RECEIPT_FILENAME
    while True:
        receipt = read_private_json(receipt_path)
        if isinstance(receipt, dict) and receipt.get("code") == code:
            return receipt
        if time.monotonic() >= deadline:
            return None
        time.sleep(POLL_INTERVAL_SECONDS)


def run_verify(agent_name: str, timeout: int) -> int:
    """Wait for the hook of `agent_name` to scan a fresh code. Returns the exit code."""
    agent = AGENTS[agent_name].display_name
    if is_root():
        # The hook runs as the user and only trusts files that user owns.
        click.echo(
            f"{click.style('✗', fg='red')} Run --verify as the user who runs {agent},"
            " not as root: the hook looks for the code in that user's cache folder."
        )
        return 1
    code = f"ggshield-check-{secrets.token_hex(4)}"
    cache_dir = get_cache_dir()
    pending_path = cache_dir / PENDING_FILENAME
    receipt_path = cache_dir / RECEIPT_FILENAME
    events = READ_EVENTS if agent_name in FILE_READ_AGENTS else PROMPT_EVENTS
    unwritable = (
        f"{click.style('✗', fg='red')} Could not write {pending_path}: check"
        " that ggshield's cache folder is writable."
    )
    # Held for the whole run: one check at a time, and the OS releases it when the
    # process dies, so a killed run never blocks the next one.
    lock = filelock.FileLock(cache_dir / LOCK_FILENAME, timeout=0)
    try:
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock.acquire()
    except filelock.Timeout:
        click.echo(
            f"{click.style('✗', fg='red')} Another --verify check is already running"
            " on this machine. Wait for it to finish, then try again."
        )
        return 1
    except OSError:
        click.echo(unwritable)
        return 1
    code_file: Optional[Path] = None
    try:
        write_private_json(
            pending_path,
            {
                "code": code,
                "agent": agent_name,
                "events": events,
                "expires_at": time.time() + timeout,
            },
        )
        if read_private_json(pending_path) is None:
            click.echo(unwritable)
            return 1
        receipt_path.unlink(missing_ok=True)
        if agent_name in FILE_READ_AGENTS:
            handle = tempfile.NamedTemporaryFile(
                "w", prefix="ggshield-verify-", suffix=".txt", delete=False
            )
            with handle:
                handle.write(f"{code}\n")
            code_file = Path(handle.name)
            message = f"Read the file {code_file}"
            scanned = "file"
        else:
            message = code
            scanned = "message"
        where = (
            f"{agent} in its interactive terminal (prompts sent in batch mode are"
            " not scanned)"
            if agent_name == "junie"
            else agent
        )
        click.echo(f"Open {where} in your usual project and send:\n")
        click.echo(f"    {message}\n")
        click.echo(
            f"Waiting for {agent} to run the ggshield hook... ({_duration(timeout)})"
        )

        receipt = _wait_for_receipt(code, timeout)
        if receipt is None:
            click.echo(
                f"{click.style('✗', fg='red')} No matching hook scan within"
                f" {_duration(timeout)}.\n"
                "  Most likely:\n"
                f"  - {agent} has not approved or trusted the ggshield hook\n"
                "  - hooks are disabled in this project\n"
                f"  - {agent} runs elsewhere (a container, over SSH)"
            )
            return 1
        at = datetime.fromtimestamp(receipt["time"]).strftime("%H:%M:%S")
        mark = click.style("✓", fg="green")
        click.echo(
            f"{mark} {agent} ran the ggshield hook at {at}"
            f" ({receipt['event']} event)\n"
            f"{mark} GitGuardian scanned the {scanned}"
        )
        return 0
    finally:
        pending_path.unlink(missing_ok=True)
        receipt_path.unlink(missing_ok=True)
        if code_file:
            code_file.unlink(missing_ok=True)
        lock.release()
