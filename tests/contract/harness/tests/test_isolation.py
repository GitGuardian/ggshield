"""Isolation between runs, with and without --per-case-setup: what a run leaves
behind never reaches the next one, and a broken mock fails its own run only."""

import http.client
import random
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Dict, Iterator, List

import pytest

from tests.contract.harness.api_calls import Call, Request, Response
from tests.contract.harness.mock_server import (
    STDLIB_SHUTDOWN_POLL,
    MockServer,
    ReplayMockServer,
    _IPv6Server,
)
from tests.contract.harness.runner import run
from tests.contract.harness.sandbox import make_root, restrict_to_user
from tests.contract.harness.spec import Spec


@pytest.fixture(params=["shared", "per-case"])
def setup_mode(request, tmp_path: Path) -> Iterator[Dict]:
    """How ContractCase makes sandbox roots and mock servers in each mode."""
    if request.param == "per-case":
        yield {
            "root": lambda name: tmp_path / name,
            "inherits_access": False,
            "stdlib_defaults": True,
        }
        return
    parent = tmp_path / "sandboxes"
    parent.mkdir()
    if sys.platform == "win32":
        restrict_to_user(parent)
    yield {
        "root": lambda name: make_root(parent, name),
        "inherits_access": True,
        "stdlib_defaults": False,
    }


# Writes in every folder of the sandbox, in the environment of its children, and
# sends a request the mock does not expect
LEAVE_TRACES = """
import os, urllib.request
for name in ("HOME", "GG_CONFIG_DIR", "GG_CACHE_DIR", "GG_DATA_DIR", "TMPDIR"):
    with open(os.path.join(os.environ[name], "trace.txt"), "w") as f:
        f.write("left by the previous run")
open("trace.txt", "w").write("left by the previous run")
os.environ["LEAKED_VARIABLE"] = "1"
try:
    urllib.request.urlopen(os.environ["GITGUARDIAN_API_URL"] + "/exposed/v1/leak", timeout=10)
except Exception:
    pass
"""

# Prints every file it can see in the sandbox, and the variable
LOOK_FOR_TRACES = """
import os
seen = []
for name in ("HOME", "GG_CONFIG_DIR", "GG_CACHE_DIR", "GG_DATA_DIR", "TMPDIR"):
    for folder, _, files in os.walk(os.environ[name]):
        seen += [f for f in files if f == "trace.txt"]
seen += [f for f in os.listdir(".") if f == "trace.txt"]
print(sorted(seen), os.environ.get("LEAKED_VARIABLE"))
"""


@pytest.mark.parametrize("seed", [1, 2])
def test_traces_of_a_run_never_reach_another(setup_mode: Dict, seed: int) -> None:
    """
    GIVEN runs that write in every sandbox folder, set a variable and send an
    unexpected request, mixed in a random order with runs that look for traces
    WHEN they run one after the other, in the same parent folder when shared
    THEN no run sees a trace of another, and each mock reports only its own
    request
    """
    scripts = [LEAVE_TRACES, LOOK_FOR_TRACES] * 3
    random.Random(seed).shuffle(scripts)
    for index, script in enumerate(scripts):
        mock = ReplayMockServer([], setup_mode["stdlib_defaults"])
        outputs = run(
            Spec(command=[]),
            Path("no-input"),
            [sys.executable, "-c", script],
            mock,
            setup_mode["root"](f"run{index}"),
            inherits_access=setup_mode["inherits_access"],
        )
        if script is LOOK_FOR_TRACES:
            assert outputs.stdout == "[] None\n"
            assert mock.errors == []
        else:
            assert len(mock.errors) == 1, mock.errors


class _BrokenServer(MockServer):
    """Raises, or blocks until released, on every request."""

    def __init__(self, stdlib_defaults: bool, hang: bool):
        super().__init__(stdlib_defaults)
        self.hang = hang
        self.release = threading.Event()

    def _answer(self, request: Request, *_) -> Response:
        if self.hang:
            self.release.wait(30)
        raise RuntimeError("mock crashed")


REQUEST_API = """
import os, sys, urllib.request
try:
    urllib.request.urlopen(os.environ["GITGUARDIAN_API_URL"] + "/exposed/v1/health", timeout=2)
except Exception as error:
    sys.exit(f"no answer: {type(error).__name__}")
print("answered")
"""


@pytest.mark.parametrize("hang", [False, True], ids=["crashed", "hung"])
def test_broken_mock_fails_its_own_run_only(setup_mode: Dict, hang: bool) -> None:
    """
    GIVEN a mock that crashes, or never answers, on a request
    WHEN a run sends one, then another run uses a working mock
    THEN the first run fails without waiting for its mock, and the second
    gets its answer
    """
    broken = _BrokenServer(setup_mode["stdlib_defaults"], hang)
    start = time.monotonic()
    try:
        outputs = run(
            Spec(command=[]),
            Path("no-input"),
            [sys.executable, "-c", REQUEST_API],
            broken,
            setup_mode["root"]("broken"),
            inherits_access=setup_mode["inherits_access"],
        )
    finally:
        broken.release.set()
    assert outputs.exit_code == 1
    assert "no answer" in outputs.stderr
    assert time.monotonic() - start < 20

    health = Request(method="GET", uri="/v1/health")
    answer = Call(request=health, response=Response(status=200, body="{}"))
    working = ReplayMockServer([answer], setup_mode["stdlib_defaults"])
    outputs = run(
        Spec(command=[]),
        Path("no-input"),
        [sys.executable, "-c", REQUEST_API],
        working,
        setup_mode["root"]("next"),
        inherits_access=setup_mode["inherits_access"],
    )
    assert (outputs.exit_code, outputs.stdout) == (0, "answered\n")
    assert working.errors == [] and working.unused() == []


def test_mock_stops_without_waiting_for_the_stdlib_poll() -> None:
    """
    GIVEN a mock with the fast shutdown poll
    WHEN it stops
    THEN it does not wait up to the stdlib's 0.5 s
    """
    durations: List[float] = []
    for _ in range(5):
        mock = ReplayMockServer([])
        with mock:
            start = time.monotonic()
        durations.append(time.monotonic() - start)
    assert max(durations) < STDLIB_SHUTDOWN_POLL / 2


def _has_ipv6_loopback() -> bool:
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _has_ipv6_loopback(), reason="no IPv6 loopback")
def test_mock_answers_on_both_loopback_addresses() -> None:
    """
    GIVEN a mock
    WHEN a client connects to `localhost` over IPv4 or IPv6
    THEN the mock answers on both, with no refused connection to wait for
    """
    with ReplayMockServer([]) as mock:
        port = int(mock.url.rsplit(":", 1)[1])
        for host in ("127.0.0.1", "::1"):
            connection = http.client.HTTPConnection(host, port, timeout=5)
            connection.request("GET", "/exposed/v1/health")
            assert connection.getresponse().status
            connection.close()


@pytest.mark.skipif(not _has_ipv6_loopback(), reason="no IPv6 loopback")
def test_mock_does_not_share_a_port_another_socket_listens_on() -> None:
    """
    GIVEN a socket listening on ::1
    WHEN a mock binds the same port of ::1
    THEN the bind fails (on Windows SO_REUSEADDR would let it succeed), so the
    mock takes another port and ggshield cannot reach the other listener
    """
    with socket.socket(socket.AF_INET6) as other:
        other.bind(("::1", 0))
        other.listen()
        with pytest.raises(OSError):
            _IPv6Server(("::1", other.getsockname()[1]), BaseHTTPRequestHandler)


def test_mock_starts_without_a_host_name_lookup(monkeypatch) -> None:
    """
    GIVEN host name lookups that fail (on macOS runners they can take 35 s)
    WHEN a mock starts
    THEN it does not look up a host name
    """

    def no_lookup(*args):
        raise AssertionError("host name lookup")

    monkeypatch.setattr(socket, "getfqdn", no_lookup)
    with ReplayMockServer([]):
        pass
