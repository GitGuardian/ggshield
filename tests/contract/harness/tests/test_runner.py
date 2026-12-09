"""Tests of one command run (no ggshield involved: a Python script stands in)."""

import os
import sys
from pathlib import Path

import pytest

from tests.contract.harness.api_calls import Call, Request, Response
from tests.contract.harness.mock_server import ReplayMockServer
from tests.contract.harness.runner import SetupError, _hook_executable, run
from tests.contract.harness.sandbox import CHECKS_PERMISSIONS
from tests.contract.harness.spec import Spec


SCRIPT = """
import os, sys
sys.stdout.buffer.write(("\\x1b[32m" + os.getcwd() + "\\x1b[0m\\r\\n").encode())
with open("out.txt", "w") as f:
    f.write("written")
sys.exit(3)
"""


def test_run_collects_cleaned_outputs_and_written_files(tmp_path: Path) -> None:
    """
    GIVEN a command that prints its working directory in colour with \\r\\n,
    writes a file and exits with 3
    WHEN it is run in a sandbox
    THEN the output is cleaned and uses placeholders, and the file is collected
    """
    outputs = run(
        Spec(command=[]),
        tmp_path / "test",
        [sys.executable, "-c", SCRIPT],
        ReplayMockServer([]),
        tmp_path / "sandbox",
    )

    assert outputs.exit_code == 3
    assert outputs.stdout == "{{work}}\n"
    assert outputs.stderr == ""
    assert outputs.written.files == {"work/out.txt": "written"}
    assert outputs.written.permissions == (
        {"work/out.txt": "0644"} if CHECKS_PERMISSIONS else {}
    )
    assert outputs.written.deleted == []


def test_cwd_runs_the_command_in_a_subdirectory_of_work(tmp_path: Path) -> None:
    """
    GIVEN a test whose cwd is a subdirectory of {{work}} that work/ does not hold
    WHEN it is run
    THEN the command runs there, and the file it writes is collected under it
    """
    outputs = run(
        Spec(command=[], cwd="sub/dir"),
        tmp_path / "test",
        [sys.executable, "-c", SCRIPT],
        ReplayMockServer([]),
        tmp_path / "sandbox",
    )

    assert outputs.stdout == "{{work}}" + os.sep + os.path.join("sub", "dir") + "\n"
    assert outputs.written.files == {"work/sub/dir/out.txt": "written"}


ARGV0_SCRIPT = """
import os
import sys
print(sys.argv[1])
"""


def test_the_running_ggshield_shows_as_a_placeholder(tmp_path: Path) -> None:
    """
    GIVEN a command run through a symbolic link to its executable, which
    prints the path given as {{ggshield}} in its arguments
    WHEN it is run
    THEN the canonical path of the executable is expanded in the command,
    and shows as {{ggshield}} in the output
    """
    if sys.platform == "win32":
        pytest.skip("symbolic links need privileges on Windows")
    link = tmp_path / "python"
    link.symlink_to(Path(sys.executable).resolve())

    outputs = run(
        Spec(command=["{{ggshield}}"]),
        tmp_path / "test",
        [str(link), "-c", ARGV0_SCRIPT],
        ReplayMockServer([]),
        tmp_path / "sandbox",
    )

    assert outputs.exit_code == 0, outputs.stderr
    assert outputs.stdout == "{{ggshield}}\n"


def test_python_ggshield_is_its_main_module() -> None:
    """
    GIVEN the Python implementation, run as `python -m ggshield`
    WHEN the path of the running ggshield is computed
    THEN it is the `__main__.py` of the ggshield package, which Python
    writes into the hooks it installs
    """
    import ggshield

    path = _hook_executable([sys.executable, "-m", "ggshield"])

    assert path == str(Path(ggshield.__file__).parent / "__main__.py")


HEAD_SCRIPT = """
import subprocess, sys
sys.stdout.write(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True))
"""


def _run_with_setup(setup, sandbox: Path):
    return run(
        Spec(command=[], setup=setup),
        sandbox.parent / "test",
        [sys.executable, "-c", HEAD_SCRIPT],
        ReplayMockServer([]),
        sandbox,
    )


def test_setup_builds_the_same_commit_on_every_run(tmp_path: Path) -> None:
    """
    GIVEN setup steps that create a repository with one commit
    WHEN the test is run twice
    THEN the command sees the same commit hash both times, and the
    repository created by setup is not reported as written
    """
    setup = [["git", "init"], ["git", "commit", "--allow-empty", "-m", "first"]]

    first = _run_with_setup(setup, tmp_path / "first")
    second = _run_with_setup(setup, tmp_path / "second")

    assert first.exit_code == 0, first.stderr
    assert len(first.stdout.strip()) == 40
    assert first.stdout == second.stdout
    assert first.written.files == {}


def test_failing_setup_step_is_reported(tmp_path: Path) -> None:
    """
    GIVEN a setup step that fails
    WHEN the test is run
    THEN SetupError names the step and shows git's output
    """
    with pytest.raises(SetupError) as error:
        _run_with_setup([["git", "commit", "-m", "no repository"]], tmp_path / "s")

    assert "['git', 'commit', '-m', 'no repository']" in str(error.value)
    assert "not a git repository" in str(error.value)


POST_CWD_SCRIPT = """
import json, os, urllib.request
body = json.dumps([{"filename": os.getcwd() + "/a.py", "document": "x"}])
request = urllib.request.Request(
    os.environ["GITGUARDIAN_API_URL"] + "/exposed/v1/multiscan",
    data=body.encode(),
    headers={"Content-Type": "application/json"},
)
urllib.request.urlopen(request, timeout=10)
"""


def test_request_with_sandbox_path_matches_recorded_call(tmp_path: Path) -> None:
    """
    GIVEN a recorded call whose request body names {{work}}/a.py
    WHEN the command, pointed at the mock by the environment run() builds,
    sends the same request with its real working directory
    THEN the call matches: run() collapses the sandbox paths in requests
    """
    recorded = Call(
        request=Request(
            method="POST",
            uri="/v1/multiscan",
            body='[{"filename": "{{work}}/a.py", "document": "x"}]',
        ),
        response=Response(status=200, body="[]"),
    )
    mock = ReplayMockServer([recorded])

    outputs = run(
        Spec(command=[]),
        tmp_path / "test",
        [sys.executable, "-c", POST_CWD_SCRIPT],
        mock,
        tmp_path / "sandbox",
    )

    assert outputs.exit_code == 0, outputs.stderr
    assert mock.errors == []
    assert mock.unused() == []


COMMAND_ID_SCRIPT = """
import json, os, sys, urllib.request
command_id = "3f2b6c1e-0d4a-4e8b-9c7f-5a1d2e3b4c5d"
request = urllib.request.Request(
    os.environ["GITGUARDIAN_API_URL"] + "/exposed/v1/multiscan",
    data=b"[]",
    headers={"Content-Type": "application/json", "GGShield-Command-Id": command_id},
)
urllib.request.urlopen(request, timeout=10)
with open("out.json", "w") as f:
    json.dump({"id": command_id}, f)
sys.stdout.write(json.dumps({"id": command_id}))
"""


def test_command_id_sent_to_the_api_becomes_a_placeholder(tmp_path: Path) -> None:
    """
    GIVEN a command that sends a GGShield-Command-Id header, then prints the id
    and writes it to a file
    WHEN it is run
    THEN the id shows as {{command_id}} in the output and in the written file
    """
    call = Call(
        request=Request(method="POST", uri="/v1/multiscan", body="[]"),
        response=Response(status=200, body="[]"),
    )

    outputs = run(
        Spec(command=[]),
        tmp_path / "test",
        [sys.executable, "-c", COMMAND_ID_SCRIPT],
        ReplayMockServer([call]),
        tmp_path / "sandbox",
    )

    assert outputs.exit_code == 0, outputs.stderr
    assert outputs.stdout == '{"id": "{{command_id}}"}'
    assert outputs.written.files == {"work/out.json": '{"id": "{{command_id}}"}'}
