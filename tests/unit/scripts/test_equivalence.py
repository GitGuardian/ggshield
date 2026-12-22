import json
import subprocess
import sys
from pathlib import Path


EQUIVALENCE = Path(__file__).parents[3] / "rust" / "tests" / "equivalence.py"
sys.path.insert(0, str(EQUIVALENCE.parent))
import equivalence as eq  # noqa: E402


IDS = [gid for gid, _ in eq.GROUPS]


def outcome(stdout: bytes) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], 0, stdout=stdout, stderr=b"")


def test_group_ids_are_unique():
    assert len(IDS) == len(set(IDS))


def test_list_prints_every_group():
    run = subprocess.run(
        [sys.executable, str(EQUIVALENCE), "--list"], capture_output=True, text=True
    )
    assert run.stdout.split() == IDS


def test_no_failures_is_equivalent(capsys):
    assert eq.judge([]) == 0
    assert "RESULT: EQUIVALENT" in capsys.readouterr().out


def test_known_divergences_pass(capsys):
    known = ["secret/claude/post_bash", "secret-unknown/claude/post_bash"]
    assert eq.judge(known) == 0
    assert "RESULT: OK (2 known divergence(s), 0 unexpected)" in capsys.readouterr().out


def test_a_bad_verdict_fails(capsys):
    failures = []
    py = outcome(b'{"permissionDecision": "deny"}')
    rs = outcome(b'{"permissionDecision": "allow"}')
    eq.report(
        failures,
        "secret/claude/pre_read",
        eq.same_stdout(py.stdout, rs.stdout),
        True,
        py,
        rs,
    )
    assert failures == ["secret/claude/pre_read"]
    assert eq.judge(failures) == 1
    assert "  - secret/claude/pre_read" in capsys.readouterr().out


def test_a_mismatched_request_body_fails(capsys):
    failures = []
    same = outcome(b'{"continue": true}')
    py_body = json.dumps([{"filename": "a.env", "document": "AWS_KEY=1"}])
    rs_body = json.dumps([{"filename": "a.env", "document": "AWS_KEY=2"}])
    request_ok = eq.same_requests([py_body], [rs_body])
    eq.report(failures, "config/ignored_path", True, request_ok, same, same)
    assert failures == ["config/ignored_path"]
    assert eq.judge(failures) == 1
    assert "  - config/ignored_path" in capsys.readouterr().out
