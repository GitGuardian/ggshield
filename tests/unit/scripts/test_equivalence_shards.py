import json
import subprocess
import sys
from pathlib import Path

import pytest


EQUIVALENCE = Path(__file__).parents[3] / "rust" / "tests" / "equivalence.py"
sys.path.insert(0, str(EQUIVALENCE.parent))
import equivalence as eq  # noqa: E402


IDS = [gid for gid, _, _ in eq.GROUPS]


def outcome(stdout: bytes) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], 0, stdout=stdout, stderr=b"")


def shard_reports(tmp_path, shards, failures_of=None):
    """One report file per shard, as `--shard K/N --report` writes them."""
    paths = []
    for k in range(shards):
        groups = eq.shard_groups(k, shards)
        failures = [f for g in groups for f in (failures_of or {}).get(g, [])]
        path = tmp_path / f"eq-{k}.json"
        path.write_text(json.dumps({"groups": groups, "failures": failures}))
        paths.append(path)
    return paths


def aggregate(paths):
    run = subprocess.run(
        [sys.executable, str(EQUIVALENCE), "--aggregate", *map(str, paths)],
        capture_output=True,
        text=True,
    )
    return run.returncode, run.stdout


def test_group_ids_are_unique():
    assert len(IDS) == len(set(IDS))


@pytest.mark.parametrize("shards", [1, 2, 3, 4, len(eq.GROUPS) + 2])
def test_every_group_lands_in_exactly_one_shard(shards):
    landed = [g for k in range(shards) for g in eq.shard_groups(k, shards)]
    assert sorted(landed) == sorted(IDS)


def test_list_prints_every_group():
    run = subprocess.run(
        [sys.executable, str(EQUIVALENCE), "--list"], capture_output=True, text=True
    )
    assert run.stdout.split() == IDS


def test_clean_shards_are_equivalent(tmp_path):
    code, out = aggregate(shard_reports(tmp_path, 3))
    assert code == 0
    assert "RESULT: EQUIVALENT" in out


def test_known_divergences_apply_once_across_shards(tmp_path):
    known = {"agents": ["secret/claude/post_bash", "secret-unknown/claude/post_bash"]}
    code, out = aggregate(shard_reports(tmp_path, 3, known))
    assert code == 0
    assert "RESULT: OK (2 known divergence(s), 0 unexpected)" in out


def test_a_bad_verdict_fails_the_aggregate(tmp_path):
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
    code, out = aggregate(shard_reports(tmp_path, 2, {"agents": failures}))
    assert code == 1
    assert "  - secret/claude/pre_read" in out


def test_a_mismatched_request_body_fails_the_aggregate(tmp_path):
    failures = []
    same = outcome(b'{"continue": true}')
    py_body = json.dumps([{"filename": "a.env", "document": "AWS_KEY=1"}])
    rs_body = json.dumps([{"filename": "a.env", "document": "AWS_KEY=2"}])
    request_ok = eq.same_requests([py_body], [rs_body])
    eq.report(failures, "config/ignored_path", True, request_ok, same, same)
    assert failures == ["config/ignored_path"]
    code, out = aggregate(shard_reports(tmp_path, 2, {"config": failures}))
    assert code == 1
    assert "  - config/ignored_path" in out


def test_a_missing_shard_report_fails(tmp_path):
    paths = shard_reports(tmp_path, 3)
    code, out = aggregate(paths[:2])
    missing = eq.shard_groups(2, 3)[0]
    assert code == 1
    assert f"group {missing}: ran 0 times" in out


def test_a_duplicate_shard_fails(tmp_path):
    paths = shard_reports(tmp_path, 2)
    code, out = aggregate(paths + paths[:1])
    assert code == 1
    assert f"group {eq.shard_groups(0, 2)[0]}: ran 2 times" in out


def test_an_unknown_group_fails(tmp_path):
    paths = shard_reports(tmp_path, 1)
    stray = tmp_path / "stray.json"
    stray.write_text(json.dumps({"groups": ["gone"], "failures": []}))
    code, out = aggregate(paths + [stray])
    assert code == 1
    assert "unknown group gone" in out
