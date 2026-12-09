"""Each agent's last AI hook run, kept on this machine for `ggshield machine doctor`.

One file per agent, overwritten by every run an agent made: the hook command
records neither probes nor the setup warm-up. It holds names and timestamps, never
what was scanned. rust/src/subcommands/secret/scan/ai_hook/status.rs writes the
same file.
"""

import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from ggshield.core.dirs import get_cache_dir

from .agents import AGENTS
from .cache import read_private_json, write_private_json


# Doctor reads a file of any other version as "no data".
STATUS_VERSION = 1


def status_path(agent_name: str) -> Path:
    return get_cache_dir() / f"ai_hook_status_{agent_name}.json"


def read_status(agent_name: str) -> Optional[Dict[str, Any]]:
    """The agent's status, or None when there is none we can trust."""
    data = read_private_json(status_path(agent_name))
    if isinstance(data, dict) and data.get("version") == STATUS_VERSION:
        return data
    return None


def _write_status(agent_name: str, status: Dict[str, Any]) -> None:
    # Staged and renamed: the hooks of one event run in parallel. Two of them can
    # still drop each other's `last_scan`; the next scan restores it.
    path = status_path(agent_name)
    temp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    write_private_json(temp, status)
    try:
        # write_private_json swallows its errors: never put a torn file in place.
        if read_private_json(temp) == status:
            os.replace(temp, path)
    except OSError:
        pass
    finally:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass


def record_run(stdin_content: str, outcome: str, error: str = "") -> None:
    """Record this run for the agent that sent `stdin_content`.

    `outcome` is "scanned", "replayed", "skipped" or "failed", with `error` saying
    why. Best effort: a lost write never changes the hook's answer.
    """
    try:
        data = json.loads(stdin_content)
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    agent = next((a for a in AGENTS.values() if a.is_caller(data)), None)
    if agent is None:
        return
    now = int(time.time())
    event = data.get("hook_event_name") or data.get("hookEventName")
    # Keep what this run does not replace: the last scan, and when setup
    # configured the hook.
    status = read_status(agent.name) or {}
    status.update(
        version=STATUS_VERSION,
        last_run=now,
        last_event=event if isinstance(event, str) else "",
        last_outcome=outcome,
    )
    status.pop("last_error", None)
    if outcome == "failed":
        status["last_error"] = error
    if outcome == "scanned":
        status["last_scan"] = now
    _write_status(agent.name, status)


def mark_configured(agent_name: str) -> None:
    """Record that `machine setup` configured this agent's hook."""
    status = read_status(agent_name) or {"version": STATUS_VERSION}
    status["configured_at"] = int(time.time())
    _write_status(agent_name, status)


def _ago(seconds: int) -> str:
    if seconds < 60:
        return "just now"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes}m ago"
    hours = minutes // 60
    return f"{hours}h ago" if hours < 48 else f"{hours // 24}d ago"


def _when(timestamp: int) -> str:
    try:
        return datetime.fromtimestamp(timestamp).strftime("%a %d %b %H:%M")
    except (OverflowError, OSError, ValueError):  # not a date this platform has
        return str(timestamp)


def describe(status: Optional[Dict[str, Any]], now: int) -> Tuple[bool, str]:
    """Whether the hook scans, as far as this machine knows, and in a few words.

    No file proves nothing: an older ggshield ran hooks without writing one.
    """

    def stamp(key: str) -> Optional[int]:
        value = (status or {}).get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    last_run, last_scan = stamp("last_run"), stamp("last_scan")
    if last_run is None:
        if stamp("configured_at") is None:
            return True, "no data"
        return True, "configured, never ran"
    assert status is not None
    if status.get("last_outcome") == "failed":
        error = status.get("last_error")
        if last_scan is None:
            return False, f"runs but never scanned: {error}"
        return False, f"runs but not scanning since {_when(last_scan)}: {error}"
    if last_scan is None:
        return True, f"ran {_ago(now - last_run)}, nothing to scan yet"
    return True, f"last scan {_ago(now - last_scan)}"
