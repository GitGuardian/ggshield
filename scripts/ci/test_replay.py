import copy
import json
from pathlib import Path

import pytest
import replay
import yaml


FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "replay-dec14-17.json").read_text()
)
CASES = {case["run_id"]: case for case in FIXTURE["cases"]}
# A case the planner narrows: its narrowest plan reuses the Python 3.9 build cells
NARROW = CASES[49495057218]


def failure(job, step, workflow="ci.yml", cause="reproducible"):
    return {
        "workflow": workflow,
        "run_id": 1,
        "job_id": 2,
        "job": job,
        "steps": [step],
        "tests": [],
        "cause": cause,
        "marker": None,
    }


def with_failures(case, *failures):
    case = copy.deepcopy(case)
    case["failures"] = list(failures)
    return case


def test_the_inventory_is_recorded():
    assert sorted(CASES) == sorted(replay.INVENTORY)


def test_the_fixture_holds_ids_paths_and_shas_only():
    for case in FIXTURE["cases"]:
        assert set(case) == {
            "run_id",
            "url",
            "created_at",
            "pr",
            "head_repo",
            "trust",
            "base",
            "head",
            "merge_base",
            "changes",
            "failures",
        }
        assert case["changes"], "a case without changed paths replays nothing"
        for f in case["failures"]:
            assert set(f) == set(failure("job", "step"))
            assert not any("\n" in t or " " in t for t in f["tests"])


@pytest.mark.parametrize("run_id", sorted(CASES))
@pytest.mark.parametrize("narrowest", [False, True])
def test_every_reproducible_failure_is_caught(run_id, narrowest):
    result = replay.replay(CASES[run_id], narrowest)
    missed = [
        (r["job"], r["why"])
        for r in result["rows"]
        if r["cause"] == "reproducible"
        and not r["caught"]
        and r["job"] not in replay.MAIN_ONLY
    ]
    assert missed == []
    assert result["gate"] == "failure"
    assert set(result["red"]) >= {i for r in result["rows"] for i in r["owners"]}


@pytest.mark.parametrize("fault", sorted(replay.FAULTS))
@pytest.mark.parametrize("run_id", sorted(CASES))
@pytest.mark.parametrize("narrowest", [False, True])
def test_no_fault_leaves_the_gate_green(fault, run_id, narrowest):
    assert replay.inject(CASES[run_id], fault, narrowest) != "success"


def test_every_failed_step_still_runs_in_its_job():
    # A caught failure assumes its job still runs the step that failed
    ci = yaml.safe_load((replay.ROOT / ".github" / "workflows" / "ci.yml").read_text())
    steps = {}
    for key, job in ci["jobs"].items():
        name = job.get("name", key)
        steps.setdefault(name, set()).update(
            s["name"] for s in job.get("steps", []) if "name" in s
        )
    for case in FIXTURE["cases"]:
        for f in case["failures"]:
            if f["workflow"] != "ci.yml" or f["cause"] != "reproducible":
                continue
            names = [n for n in steps if f["job"] == n or f["job"].startswith(n + " (")]
            assert names, f["job"]
            for step in f["steps"]:
                assert any(step in steps[n] for n in names), (f["job"], step)


@pytest.mark.parametrize("run_id", sorted(CASES))
@pytest.mark.parametrize("narrowest", [False, True])
def test_a_passing_replay_is_green(run_id, narrowest):
    # The faults and failures above start from this state: without it, they prove nothing.
    case = CASES[run_id]
    plan = replay.plan_case(case, narrowest)
    judged = replay.gate.evaluate(plan, replay.snapshot(case, plan, []))
    assert [e for e in judged["entries"] if e["result"] != replay.gate.PASS] == []
    assert judged["state"] == "success"


def test_the_narrowest_plan_reuses_checks():
    # Reuse is what the narrowest column tests: without it, it repeats the plan column.
    plan = replay.plan_case(NARROW, narrowest=True)
    assert sum(c["decision"] == "reuse" for c in plan["checks"]) == 18


def test_a_failure_in_a_reused_check_is_missed():
    case = with_failures(
        NARROW, failure("Build and Test (ubuntu-22.04, 3.9)", "Run unit tests")
    )
    assert replay.replay(case)["rows"][0]["caught"]
    row = replay.replay(case, narrowest=True)["rows"][0]
    assert not row["caught"]
    assert row["why"] == "ci/build/ubuntu-22.04/py3.9 reuse"
    text, ok = replay.report({"cases": [case]})
    assert not ok
    assert "MISSED" in text


def test_a_job_the_candidate_does_not_know_is_missed():
    case = with_failures(NARROW, failure("Some new job", "Run it"))
    row = replay.replay(case)["rows"][0]
    assert (row["caught"], row["why"]) == (
        False,
        "no candidate check runs this job",
    )


def test_external_failures_do_not_need_a_catch():
    case = with_failures(
        NARROW,
        failure("Some new job", "Run it", cause="external"),
        failure("Build and Test (windows-2022, 3.13)", "Run contract tests (Rust)"),
    )
    text, ok = replay.report({"cases": [case]})
    assert ok
    assert "    1  external\n" in text
    assert "    1  reproducible\n" in text


def test_a_case_with_only_external_failures_passes():
    case = with_failures(NARROW, failure("Some new job", "Run it", cause="external"))
    assert replay.replay(case)["gate"] == "success"
    assert replay.report({"cases": [case]})[1]


def test_markers_count_in_failed_steps_only():
    log = "\n".join(
        [
            "\ufeff2026-12-15T16:00:01.1Z toomanyrequests, then the pull is retried",
            "2026-12-15T16:10:00.1Z FAILED tests/a.py::test_one",
            "2026-12-15T16:20:00.1Z FAILED tests/b.py::test_two",
        ]
    )
    steps = [
        {
            "name": "Pull",
            "conclusion": "success",
            "started_at": "2026-12-15T16:00:00Z",
            "completed_at": "2026-12-15T16:01:00Z",
        },
        {
            "name": "Run unit tests",
            "conclusion": "failure",
            "started_at": "2026-12-15T16:09:00Z",
            "completed_at": "2026-12-15T16:10:00Z",
        },
    ]
    lines = replay.failed_step_lines(log, steps)
    assert replay.cause(lines) == ("reproducible", None)
    assert replay.test_ids(lines) == ["tests/a.py::test_one"]
    # A job that failed outside any step keeps its whole log
    assert replay.failed_step_lines(log, steps[:1]) == log


def test_a_workflow_re_run_to_success_keeps_its_first_attempt(monkeypatch):
    head = "a" * 40
    runs = [
        {"id": 1, "conclusion": "failure", "run_attempt": 1},
        {"id": 2, "conclusion": "success", "run_attempt": 2},
        {"id": 3, "conclusion": "success", "run_attempt": 1},
        {"id": 4, "conclusion": "cancelled", "run_attempt": 1},
    ]
    run = {
        "id": 1,
        "head_sha": head,
        "html_url": "u",
        "created_at": "t",
        "head_repository": {"full_name": "o/r"},
    }

    class FakeApi(replay.Api):
        def json(self, path):
            return {"workflow_runs": runs} if "head_sha=" in path else run

    read = []
    monkeypatch.setattr(
        replay, "find_pr", lambda *a: {"number": 7, "base": {"sha": "b" * 40}}
    )
    monkeypatch.setattr(replay, "ensure_commit", lambda *a: None)
    monkeypatch.setattr(replay.pc, "read_diff", lambda *a: ("c" * 40, []))
    monkeypatch.setattr(
        replay, "failures", lambda api, repo, r, cache: read.append(r["id"]) or []
    )
    replay.record_case(FakeApi("o/r", "", 10, 0), "o/r", 1, Path("."), Path("cache"))
    assert read == [1, 2]


@pytest.mark.parametrize(
    "job, owners",
    [
        (
            "Build and Test (windows-2022, 3.13)",
            ["ci/build/windows-2022/py3.13"]
            + [f"ci/contract_shards/windows-2022/{n}" for n in range(6)],
        ),
        # macOS has no contract shards: the Build and Test cell still runs them
        ("Build and Test (macos-26, 3.13)", ["ci/build/macos-26/py3.13"]),
    ],
)
def test_the_contract_step_also_runs_in_the_shards(job, owners):
    plan = replay.plan_case(NARROW)
    found = replay.owners(failure(job, "Run contract tests (Rust)"), plan)
    assert sorted(found) == sorted(owners)


def test_the_equivalence_comparison_also_runs_in_the_shards():
    plan = replay.plan_case(NARROW)
    found = replay.owners(
        failure("AI hook equivalence (Rust/Python)", "Compare against the Python hook"),
        plan,
    )
    assert sorted(found) == ["ci/ai_hook_equivalence"] + [
        f"ci/ai_hook_equivalence_shards/{n}" for n in range(3)
    ]


def test_test_ids_by_log_format():
    log = "\n".join(
        [
            "2026-12-16T10:00:00.0Z FAILED tests/a.py::test_one - AssertionError",
            "2026-12-16T10:00:00.0Z ERROR tests/b.py::test_two[x-y] - Error",
            "2026-12-16T10:00:00.0Z   [DIFF ] secret/claude/pre_bash  (req=same)",
            "2026-12-16T10:00:00.0Z   [MATCH] secret/claude/pre_read  (req=same)",
            "2026-12-16T10:00:00.0Z test hooks::tests::blocks ... FAILED",
            "2026-12-16T10:00:00.0Z test hooks::tests::passes ... ok",
            "2026-12-16T10:00:00.0Z FAILED",
        ]
    )
    assert replay.test_ids(log) == [
        "hooks::tests::blocks",
        "secret/claude/pre_bash",
        "tests/a.py::test_one",
        "tests/b.py::test_two[x-y]",
    ]


@pytest.mark.parametrize(
    "line, cause",
    [
        ("toomanyrequests: too many failed login attempts", "external"),
        (
            'Error response from daemon: Get "https://registry-1.docker.io/v2/x": EOF',
            "external",
        ),
        ("File has unexpected size. Mirror sync in progress?", "external"),
        ("Error: slow_gitguardian_api server did not start", "flaky"),
        ("error[E0425]: cannot find function", "reproducible"),
    ],
)
def test_cause(line, cause):
    assert replay.cause(line)[0] == cause


def test_missing_tests(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "kept.py").touch()
    fixture = {
        "cases": [
            with_failures(
                NARROW,
                dict(
                    failure("job", "step"),
                    tests=["tests/kept.py::a", "tests/gone.py::b", "secret/x"],
                ),
            )
        ]
    }
    assert replay.missing_tests(fixture, tmp_path) == ["tests/gone.py::b"]


def test_live_check_fails_on_a_different_diff(monkeypatch):
    case = NARROW
    changes = replay.to_changes(case)
    monkeypatch.setattr(replay, "ensure_commit", lambda *a: None)
    monkeypatch.setattr(
        replay.pc, "read_diff", lambda *a: (case["merge_base"], changes)
    )
    replay.check_live(case, Path("."))
    monkeypatch.setattr(
        replay.pc, "read_diff", lambda *a: (case["merge_base"], changes[1:])
    )
    with pytest.raises(SystemExit, match="recorded diff differs"):
        replay.check_live(case, Path("."))


class FakeResponse:
    def __init__(self, remaining):
        self.headers = {"X-RateLimit-Remaining": str(remaining)}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def read(self):
        return b"{}"


@pytest.mark.parametrize(
    "remaining, max_calls, calls",
    [(5000, 1, 1), (999, 10, 1)],
)
def test_api_stops_at_its_budget(monkeypatch, remaining, max_calls, calls):
    opener = type(
        "Opener", (), {"open": lambda self, req, timeout: FakeResponse(remaining)}
    )
    monkeypatch.setattr(replay.urllib.request, "build_opener", lambda *a: opener())
    api = replay.Api("o/r", "token", max_calls=max_calls, keep_remaining=1000)
    with pytest.raises(replay.Budget):
        api.json("a")
        api.json("b")
    assert api.calls == calls
