"""test.yaml: how to run the command of one contract test.

    command: [api-status, --json]
    program: git              # optional; runs `git <command>` instead of ggshield,
                              # for a git hook that calls ggshield, see README
    setup:                    # optional; commands run in {{work}} before it: git,
      - [git, init]           # or ln, chmod and mkfifo (POSIX only: the test
                              # needs skip_on_windows)
    cwd: src                  # optional; folder of {{work}} the command runs in
    env:                      # optional; for the command only; null unsets a variable
      GITGUARDIAN_INSTANCE: null
    stdin: '...'              # optional
    record_api: false         # optional; api_calls.yaml is hand-written, see Spec
    browser:                  # optional; answers the localhost server of a web
      code: contract-test-code  # login, see browser.py. The state of the authorize
                              # URL is added, unless given (null: not sent). A
                              # list of such mappings: one call each, in order
    skip_on_windows: '...'    # optional; the reason, shown when skipped
    only_on_windows: '...'    # optional; the reason, shown when skipped elsewhere
    requires_docker: true     # optional; runs the real docker, see docker.py:
                              # skipped without a daemon for Linux containers

Command, env and stdin values must be strings: YAML turns `5` into an int and `true` into a bool, and
converting them back (`True`) is a trap.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any, Dict, List, Optional, Union

import yaml

from .files import read_utf8


_ALLOWED_KEYS = {
    "command",
    "setup",
    "env",
    "stdin",
    "record_api",
    "browser",
    "skip_on_windows",
    "only_on_windows",
    "cwd",
    "program",
    "requires_docker",
}

# Setup programs that make what input folders can't hold (symbolic links, FIFOs,
# restricted permissions): POSIX only, so a test using one needs skip_on_windows
POSIX_SETUP_PROGRAMS = {"ln", "chmod", "mkfifo"}

# Setup programs that need a Docker daemon: a test using one needs requires_docker
DOCKER_SETUP_PROGRAMS = {"docker"}

# Programs a setup step may run
_SETUP_PROGRAMS = {"git"} | POSIX_SETUP_PROGRAMS | DOCKER_SETUP_PROGRAMS

# Programs the command may run instead of ggshield
_COMMAND_PROGRAMS = {"git"}


Callback = Dict[str, Optional[str]]


@dataclass
class Spec:
    command: List[str]
    setup: List[List[str]] = field(default_factory=list)
    env: Dict[str, Optional[str]] = field(default_factory=dict)
    stdin: Optional[str] = None
    # False for a hand-written api_calls.yaml (error answers the real API never
    # gives a valid key): --record-api keeps it and records expected/ from it.
    record_api: bool = True
    # Query parameters of the calls to the web login's localhost server, made
    # by the harness acting as the browser (one mapping, or a list for several
    # calls); None: the command must not open a browser
    browser: Union[None, Callback, List[Callback]] = None
    # Why the test cannot run on Windows (hidden prompts read the console
    # there, not stdin); None: it runs there too
    skip_on_windows: Optional[str] = None
    # Why the test runs on Windows only (behaviour that exists only there);
    # None: it runs everywhere
    only_on_windows: Optional[str] = None
    # Folder of {{work}} the command runs in, relative to it. Setup steps run in
    # {{work}}.
    cwd: Optional[str] = None
    # Program the command runs instead of ggshield (git, for a hook that calls
    # ggshield); None: ggshield
    program: Optional[str] = None
    # The command runs the real docker (secret scan docker): the test is
    # skipped when no daemon runs Linux containers, see docker.py
    requires_docker: bool = False

    def changes_permissions(self) -> bool:
        """Whether a setup step restricts permissions, which root ignores."""
        return any(step[0] == "chmod" for step in self.setup)

    def callbacks(self) -> List[Callback]:
        if self.browser is None:
            return []
        return self.browser if isinstance(self.browser, list) else [self.browser]


class SpecError(Exception):
    """test.yaml is invalid; the message lists every problem, one per line."""


def load(path: Path) -> Spec:
    data = yaml.safe_load(read_utf8(path)) or {}
    errors = validate(data)
    if errors:
        raise SpecError("\n".join(f"{path}: {error}" for error in errors))
    return Spec(
        command=data["command"],
        setup=data.get("setup") or [],
        env=data.get("env") or {},
        stdin=data.get("stdin"),
        record_api=data.get("record_api", True),
        browser=data.get("browser"),
        skip_on_windows=data.get("skip_on_windows"),
        only_on_windows=data.get("only_on_windows"),
        cwd=data.get("cwd"),
        program=data.get("program"),
        requires_docker=data.get("requires_docker", False),
    )


def validate(spec: Any) -> List[str]:
    """Errors in a loaded test.yaml, empty when it is valid."""
    if not isinstance(spec, dict):
        return ["must be a mapping with a `command` key"]
    errors = []
    unknown = set(spec) - _ALLOWED_KEYS
    if unknown:
        errors.append(f"unknown keys {sorted(unknown)}")

    command = spec.get("command")
    if not isinstance(command, list) or not command:
        errors.append("`command` must be a non-empty list")
    else:
        for index, arg in enumerate(command):
            if not isinstance(arg, str):
                errors.append(_not_a_string(f"command argument {index}", arg))

    setup = spec.get("setup")
    if setup is not None:
        if not isinstance(setup, list):
            errors.append("`setup` must be a list of commands")
        else:
            for index, step in enumerate(setup):
                errors.extend(_validate_setup_step(index, step))
            posix_only = sorted(
                {
                    step[0]
                    for step in setup
                    if isinstance(step, list)
                    and step
                    and step[0] in POSIX_SETUP_PROGRAMS
                }
            )
            if posix_only and not spec.get("skip_on_windows"):
                errors.append(
                    f"setup runs {posix_only}, which exist on POSIX only:"
                    " `skip_on_windows` must give the reason"
                )
            if (
                any(
                    isinstance(step, list) and step and step[0] in DOCKER_SETUP_PROGRAMS
                    for step in setup
                )
                and spec.get("requires_docker") is not True
            ):
                errors.append(
                    "setup runs docker, which needs a daemon: set `requires_docker: true`"
                )

    env = spec.get("env")
    if env is not None:
        if not isinstance(env, dict):
            errors.append("`env` must be a mapping")
        else:
            for name, value in env.items():
                if value is not None and not isinstance(value, str):
                    errors.append(
                        _not_a_string(f"env value for {name}", value, nullable=True)
                    )

    stdin = spec.get("stdin")
    if stdin is not None and not isinstance(stdin, str):
        errors.append(_not_a_string("stdin", stdin))

    record_api = spec.get("record_api", True)
    if not isinstance(record_api, bool):
        errors.append(f"`record_api` must be true or false, got {record_api!r}")

    browser = spec.get("browser")
    if browser is not None:
        callbacks = browser if isinstance(browser, list) else [browser]
        if not callbacks:
            errors.append("`browser` must not be an empty list")
        for index, callback in enumerate(callbacks):
            errors.extend(_validate_callback(index, callback))

    for key in ("skip_on_windows", "only_on_windows"):
        reason = spec.get(key)
        if reason is not None and (not isinstance(reason, str) or not reason):
            errors.append(f"`{key}` must be the reason, a non-empty string")
    if spec.get("skip_on_windows") and spec.get("only_on_windows"):
        errors.append("`skip_on_windows` and `only_on_windows` exclude each other")

    requires_docker = spec.get("requires_docker", False)
    if not isinstance(requires_docker, bool):
        errors.append(
            f"`requires_docker` must be true or false, got {requires_docker!r}"
        )

    cwd = spec.get("cwd")
    if cwd is not None:
        errors.extend(_validate_cwd(cwd))

    program = spec.get("program")
    if program is not None and (
        not isinstance(program, str) or program not in _COMMAND_PROGRAMS
    ):
        errors.append(
            f"`program` must be one of {sorted(_COMMAND_PROGRAMS)}, got {program!r}"
        )
    return errors


def _validate_callback(index: int, callback: Any) -> List[str]:
    if not isinstance(callback, dict) or not callback:
        return [f"browser call {index} must be a non-empty mapping of query parameters"]
    errors = []
    for name, value in callback.items():
        if not isinstance(name, str):
            errors.append(_not_a_string(f"browser call {index} parameter", name))
        elif value is not None and not isinstance(value, str):
            errors.append(
                _not_a_string(
                    f"browser call {index} value for {name}", value, nullable=True
                )
            )
    return errors


def _validate_cwd(cwd: Any) -> List[str]:
    if not isinstance(cwd, str):
        return [_not_a_string("cwd", cwd)]
    if "{{" in cwd:
        return [
            f"`cwd` is relative to {{{{work}}}} and takes no placeholder, got {cwd!r}"
        ]
    # PureWindowsPath splits on both separators and finds drives and roots
    path = PureWindowsPath(cwd)
    if path.anchor or ".." in path.parts:
        return [f"`cwd` must be a relative path inside {{{{work}}}}, got {cwd!r}"]
    return []


def _validate_setup_step(index: int, step: Any) -> List[str]:
    if not isinstance(step, list) or not step:
        return [f"setup step {index} must be a non-empty list"]
    errors = [
        _not_a_string(f"setup step {index} argument {position}", arg)
        for position, arg in enumerate(step)
        if not isinstance(arg, str)
    ]
    if step[0] not in _SETUP_PROGRAMS:
        errors.append(
            f"setup step {index} must run one of {sorted(_SETUP_PROGRAMS)},"
            f" got {step[0]!r}"
        )
    return errors


def _not_a_string(what: str, value: Any, nullable: bool = False) -> str:
    expected_type = "a string or null" if nullable else "a string"
    # The value YAML produced, not a suggestion: `0600` became 384 and `on`
    # became True, so only the author knows the text to quote.
    return (
        f"{what} must be {expected_type}, got {type(value).__name__} {value!r}:"
        " quote it as written in test.yaml"
    )
