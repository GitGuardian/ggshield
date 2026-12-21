import queue
import threading
import time
from typing import Any, Dict, List, Mapping, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3 import Retry

from ggshield.core.client import create_client_from_config
from ggshield.core.config import Config
from ggshield.core.machine_id import (
    _get_hostname,
    _get_machine_id,
    endpoint_registration_opt_out,
    running_on_ci,
)
from ggshield.verticals.honeytoken.targets import resolve_targets


_REGISTRATION_BUDGET = 5.0
# The longest hooks_command ward accepts.
_MAX_HOOKS_COMMAND_LENGTH = 1024


def register_endpoint(
    config: Config, agent_reports: Optional[Mapping[str, List[Dict[str, Any]]]] = None
) -> str:
    """Register this machine and its users, each with the AI agents in agent_reports.

    The message never says the agents were stored: a server that predates them
    drops the field and still answers 204.
    """
    opt_out = endpoint_registration_opt_out(config.user_config.endpoint_registration)
    if opt_out:
        return f"skipped (disabled by {opt_out})"
    if running_on_ci():
        return "skipped (CI)"

    deadline = time.monotonic() + _REGISTRATION_BUDGET
    results: queue.Queue[str] = queue.Queue(maxsize=1)

    def run() -> None:
        try:
            message = _register(config, deadline, agent_reports or {})
        except (TimeoutError, requests.Timeout):
            message = "warning: endpoint registration timed out"
        except Exception:
            message = "warning: endpoint registration failed"
        results.put(message)

    # DNS, credential stores, and identity lookup can outlive a socket timeout.
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    try:
        return results.get(timeout=max(0.0, _time_left(deadline)))
    except queue.Empty:
        return "warning: endpoint registration timed out"


def _time_left(deadline: float) -> float:
    # (t + budget) - t can round above the budget when the clock returns t twice.
    return min(_REGISTRATION_BUDGET, deadline - time.monotonic())


def _remaining(deadline: float) -> float:
    remaining = _time_left(deadline)
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _register(
    config: Config, deadline: float, agent_reports: Mapping[str, List[Dict[str, Any]]]
) -> str:
    targets = resolve_targets(None, None)
    _remaining(deadline)
    machine_id = _get_machine_id()
    _remaining(deadline)
    hostname = _get_hostname()
    _remaining(deadline)
    if not targets:
        return "warning: no users available for endpoint registration"

    client = create_client_from_config(config)
    with client.session as session:
        for adapter in session.adapters.values():
            if isinstance(adapter, HTTPAdapter):
                adapter.max_retries = Retry(total=0)
        url = client.base_uri.rstrip("/") + "/v1/endpoints/registrations"
        for start in range(0, len(targets), 200):
            body = {
                "machine_id": machine_id,
                "hostname": hostname,
                "users": [
                    _user(target.username, agent_reports)
                    for target in targets[start : start + 200]
                ],
            }
            response = session.post(
                url,
                json=body,
                headers={"Authorization": f"Token {client.api_key}"},
                timeout=_remaining(deadline),
                allow_redirects=False,
                stream=True,
            )
            try:
                if response.status_code == 404:
                    return "not available on this workspace (404)"
                if response.status_code != 204:
                    return (
                        "warning: endpoint registration failed "
                        f"(HTTP {response.status_code})"
                    )
            finally:
                response.close()
            _remaining(deadline)
    return f"registered {len(targets)} user(s)"


def _user(
    username: str, agent_reports: Mapping[str, List[Dict[str, Any]]]
) -> Dict[str, Any]:
    # A user without agents sends none: absent means not inspected, not "no hook".
    user: Dict[str, Any] = {"username": username}
    if agent_reports.get(username):
        user["agents"] = [_agent(agent) for agent in agent_reports[username]]
    return user


def _agent(agent: Dict[str, Any]) -> Dict[str, Any]:
    # The command comes from the user's settings: one ward rejects would fail the
    # registration of every user on the machine, so it is sent as unknown instead.
    command = agent.get("hooks_command")
    if command and (len(command) > _MAX_HOOKS_COMMAND_LENGTH or "\0" in command):
        return {**agent, "hooks_command": None}
    return agent
