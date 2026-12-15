"""The identity of the machine a command reports (honeytoken plant sends it in
`machine_info`): a machine id and a hostname, both different on every machine,
shown as `{{machine_id}}` and `{{hostname}}`. The username is fixed instead,
see USERNAME.

The machine id comes from the hardware (macOS, Linux, Windows). Without one,
ggshield reads it from `~/.ggshield/machine_id`, or creates it: every sandbox
gets one with a fixed id beforehand (seed_machine_id()), so the command does not
write it, and the id is the same on every run.

On Windows, the hardware id comes from WMIC or PowerShell, each given 5 seconds:
under load (tests run in parallel), the command may give up and use the fixed
id while the harness found the hardware one. Both show as `{{machine_id}}`
(machine_id_aliases()).
"""

from __future__ import annotations

import os
import platform
import socket
import sys
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterator, List, Optional

from .files import write_utf8


# getpass.getuser() reads LOGNAME, USER, LNAME then USERNAME (the one Windows
# sets) before asking the OS: set in the environment of every test, so outputs
# naming the user ("[contract-user] reconciled ...") are the same everywhere.
USERNAME = "contract-user"
USERNAME_VARIABLES = ("LOGNAME", "USER", "LNAME", "USERNAME")

# Used when the machine has no hardware id, or when the command fails to read it
FALLBACK_MACHINE_ID = "00000000-0000-4000-8000-00000000c0de"

# How long the harness waits for the hardware id: once per test worker, so it
# can afford to wait much longer than the command does
_HARNESS_LOOKUP_TIMEOUT = 60

# Hostnames that would also replace unrelated text (the mock is on localhost)
_TOO_COMMON_HOSTNAMES = {"localhost", "unknown"}


@lru_cache(maxsize=1)
def hardware_machine_id() -> Optional[str]:
    """The id ggshield derives from the hardware, None when there is none."""
    from ggshield.core import machine_id

    system = platform.system().lower()
    with _lookup_timeout(machine_id, _HARNESS_LOOKUP_TIMEOUT):
        if system == "darwin":
            return machine_id._get_macos_system_id()
        if system == "linux":
            return machine_id._get_linux_system_id()
        if sys.platform == "win32":
            return machine_id._get_windows_system_id()
    return None


@contextmanager
def _lookup_timeout(module, seconds: int) -> Iterator[None]:
    """A timeout of the harness' own lookup, as it must not give up when the
    command does not."""
    previous = module._SUBPROCESS_TIMEOUT
    module._SUBPROCESS_TIMEOUT = seconds
    try:
        yield
    finally:
        module._SUBPROCESS_TIMEOUT = previous


def seed_machine_id(home: Path) -> None:
    """Give the sandbox the fallback id ggshield would otherwise create, with
    the mode it checks (not group or world writable). Also done when there is a
    hardware id, for a command that fails to read it."""
    path = home / ".ggshield" / "machine_id"
    path.parent.mkdir(parents=True, exist_ok=True)
    write_utf8(path, FALLBACK_MACHINE_ID + "\n")
    if os.name == "posix":
        path.chmod(0o644)


def hostname() -> str:
    """The hostname the command sees: socket.gethostname(), as COMPUTERNAME
    (read first on Windows) is not passed to it."""
    try:
        return socket.gethostname() or "unknown"
    except OSError:
        return "unknown"


def machine_id_aliases() -> List[str]:
    """Other ids that also show as `{{machine_id}}`: the fixed one, when the
    placeholder stands for the hardware id."""
    if hardware_machine_id() is None:
        return []
    return [FALLBACK_MACHINE_ID]


def placeholders() -> Dict[str, str]:
    values = {"machine_id": hardware_machine_id() or FALLBACK_MACHINE_ID}
    name = hostname()
    if name.lower() not in _TOO_COMMON_HOSTNAMES:
        values["hostname"] = name
    return values
