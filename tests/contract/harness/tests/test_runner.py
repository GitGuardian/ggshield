"""Tests of one command run (no ggshield involved: a Python script stands in)."""

import os
import sys
from pathlib import Path

import pytest

from tests.contract.harness.api_calls import Call, Request, Response
from tests.contract.harness.mock_server import ReplayMockServer
from tests.contract.harness.runner import SetupError, collapse_temporary_folders, run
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


def test_setup_runs_without_the_test_env(tmp_path: Path) -> None:
    """
    GIVEN a test whose env sets GIT_DIR to a folder that does not exist
    WHEN it is run with a `git init` setup step
    THEN the setup step creates the repository in {{work}}, without GIT_DIR,
    and the command still sees GIT_DIR
    """
    outputs = run(
        Spec(
            command=[],
            setup=[["git", "init"]],
            env={"GIT_DIR": "{{tmp}}/missing"},
        ),
        tmp_path / "test",
        [sys.executable, "-c", "import os; print(os.environ['GIT_DIR'])"],
        ReplayMockServer([]),
        tmp_path / "sandbox",
    )

    assert outputs.exit_code == 0, outputs.stderr
    assert outputs.stdout.replace("\\", "/") == "{{tmp}}/missing\n"
    assert (tmp_path / "sandbox" / "work" / ".git").is_dir()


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


def test_command_runs_in_cwd(tmp_path: Path) -> None:
    """
    GIVEN a test with `cwd: src/app` and that folder in work/
    WHEN it is run
    THEN the command runs in that folder
    """
    (tmp_path / "test" / "work" / "src" / "app").mkdir(parents=True)
    (tmp_path / "test" / "work" / "src" / "app" / ".keep").write_text("")

    outputs = run(
        Spec(command=[], cwd="src/app"),
        tmp_path / "test",
        [sys.executable, "-c", "import os; print(os.getcwd())"],
        ReplayMockServer([]),
        tmp_path / "sandbox",
    )

    assert outputs.exit_code == 0, outputs.stderr
    assert outputs.stdout.replace("\\", "/") == "{{work}}/src/app\n"


def test_program_runs_instead_of_ggshield(tmp_path: Path) -> None:
    """
    GIVEN a test with `program: git` and a hook script in work/ that runs
    {{ggshield_command}}
    WHEN the command runs a git command that calls the hook
    THEN git runs the hook, and the hook runs the ggshield under test
    """
    hook = tmp_path / "test" / "work" / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True)
    hook.write_text("#!/bin/sh\n{{ggshield_command}}\n")
    hook.chmod(0o755)

    outputs = run(
        Spec(
            command=["commit", "-q", "--allow-empty", "-m", "x"],
            setup=[["git", "init", "-q"], ["git", "config", "core.hooksPath", "hooks"]],
            program="git",
        ),
        tmp_path / "test",
        [sys.executable, "-c", "print('ggshield under test')"],
        ReplayMockServer([]),
        tmp_path / "sandbox",
    )

    assert outputs.exit_code == 0, outputs.stderr
    assert outputs.stdout + outputs.stderr == "ggshield under test\n"


def test_missing_cwd_is_reported(tmp_path: Path) -> None:
    """
    GIVEN a test whose `cwd` folder does not exist after setup
    WHEN it is run
    THEN SetupError names the folder
    """
    with pytest.raises(SetupError, match="`cwd` is not a folder after setup: src"):
        run(
            Spec(command=[], cwd="src"),
            tmp_path / "test",
            [sys.executable, "-c", ""],
            ReplayMockServer([]),
            tmp_path / "sandbox",
        )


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


@pytest.mark.skipif(
    not CHECKS_PERMISSIONS or os.geteuid() == 0,
    reason="no POSIX file modes, or root ignores them",
)
def test_permissions_are_restored_after_a_failing_setup_step(tmp_path: Path) -> None:
    """
    GIVEN a setup step making a folder unreadable, then a step that fails
    WHEN the test is run
    THEN SetupError is raised, and the folder can be read again afterwards
    """
    test_folder = tmp_path / "test"
    (test_folder / "work" / "locked").mkdir(parents=True)
    (test_folder / "work" / "locked" / "a.txt").write_text("x")

    with pytest.raises(SetupError):
        run(
            Spec(
                command=[],
                setup=[["chmod", "000", "locked"], ["git", "no-such-command"]],
            ),
            test_folder,
            [sys.executable, "-c", ""],
            ReplayMockServer([]),
            tmp_path / "sandbox",
        )

    assert (tmp_path / "sandbox" / "work" / "locked" / "a.txt").read_text() == "x"


@pytest.mark.skipif(
    not CHECKS_PERMISSIONS or os.geteuid() == 0,
    reason="no POSIX file modes, or root ignores them",
)
def test_unreadable_file_is_reported_by_name(tmp_path: Path) -> None:
    """
    GIVEN a setup step making a file of the sandbox unreadable
    WHEN the test is run
    THEN SetupError names the file, instead of a bare PermissionError
    """
    test_folder = tmp_path / "test"
    (test_folder / "work").mkdir(parents=True)
    (test_folder / "work" / "secret.txt").write_text("x")

    with pytest.raises(SetupError, match="can't be read.*secret.txt"):
        run(
            Spec(command=[], setup=[["chmod", "000", "secret.txt"]]),
            test_folder,
            [sys.executable, "-c", ""],
            ReplayMockServer([]),
            tmp_path / "sandbox",
        )


@pytest.mark.parametrize(
    "path",
    ["{{tmp}}/tmpzu_pym74ggshield/archive.tar", "{{tmp}}/.tmpAb12Cd/archive.tar"],
)
def test_temporary_folder_of_the_command_becomes_a_placeholder(path: str) -> None:
    assert (
        collapse_temporary_folders(f'"id": "{path}"')
        == '"id": "{{tmp}}/{{temporary_folder}}/archive.tar"'
    )


def test_other_folders_of_tmp_are_kept() -> None:
    assert (
        collapse_temporary_folders("{{tmp}}/images/app.tar") == "{{tmp}}/images/app.tar"
    )
