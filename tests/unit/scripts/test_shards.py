import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import shards


ROOT = "tests/contract"
CI_DIR = Path(shards.__file__).parent


def case(group: str, name: str) -> str:
    return f"{ROOT}/{group}/{name}/test.yaml::{name}"


INVENTORY = sorted(
    [case("slow", f"s{i}") for i in range(3)]
    + [case("fast", f"f{i}") for i in range(6)]
    + [f"{ROOT}/harness/tests/test_x.py::test_{i}" for i in range(2)]
)
TABLE = {"slow": 10.0, "fast": 1.0, "harness": 0.1}


def reports(shard_count=3, inventory=INVENTORY, outcome="passed"):
    """The reports of a clean run, one per shard."""
    result = []
    for k in range(shard_count):
        plan = shards.make_plan(inventory, ROOT, TABLE, shard_count, k)
        plan["results"] = {
            n: {"outcome": outcome, "duration": 1.0} for n in plan["selected"]
        }
        plan["exitstatus"] = 0
        result.append(plan)
    return result


def test_partition_is_deterministic_complete_and_balanced():
    parts = shards.partition(INVENTORY, ROOT, TABLE, 3)
    assert parts == shards.partition(list(reversed(INVENTORY)), ROOT, TABLE, 3)
    assert sorted(n for p in parts for n in p) == INVENTORY
    # Each shard gets one of the three slow cases.
    assert [sum("/slow/" in n for n in p) for p in parts] == [1, 1, 1]


def test_new_groups_get_the_median_weight():
    new = case("brand_new", "n0")
    assert shards.partition([new], ROOT, TABLE, 1) == [[new]]
    parts = shards.partition(INVENTORY + [new], ROOT, TABLE, 3)
    assert sorted(n for p in parts for n in p) == sorted(INVENTORY + [new])


def test_a_clean_run_passes():
    assert shards.check(reports(), ROOT, TABLE, 3) == []


def test_a_single_shard_is_the_whole_suite():
    (only,) = reports(1)
    assert only["selected"] == INVENTORY
    assert shards.check([only], ROOT, TABLE, 1) == []


def test_a_failing_test_names_the_case_and_shard():
    runs = reports()
    failing = runs[1]["selected"][0]
    runs[1]["results"][failing]["outcome"] = "failed"
    runs[1]["exitstatus"] = 1
    assert shards.check(runs, ROOT, TABLE, 3) == [f"FAILED {failing} (shard 1)"]


def test_a_missing_report_fails():
    runs = reports()
    del runs[2]
    assert shards.check(runs, ROOT, TABLE, 3) == [
        "shard 2: no report (crashed, cancelled or never ran)"
    ]


def test_a_duplicate_shard_fails():
    runs = reports()
    runs.append(runs[0])
    assert shards.check(runs, ROOT, TABLE, 3) == [
        "shard 0: reported twice (duplicate shard)"
    ]


def test_a_test_run_twice_fails():
    runs = reports()
    stray = runs[0]["selected"][0]
    runs[1]["results"][stray] = {"outcome": "passed", "duration": 1.0}
    problems = shards.check(runs, ROOT, TABLE, 3)
    assert f"UNKNOWN {stray} (shard 1)" in problems
    assert f"DUPLICATE {stray} ran in shards [0, 1]" in problems


def test_a_test_not_run_fails():
    runs = reports()
    skipped = runs[2]["selected"][-1]
    del runs[2]["results"][skipped]
    assert shards.check(runs, ROOT, TABLE, 3) == [f"NOT RUN {skipped} (shard 2)"]


def test_a_crashed_shard_fails():
    runs = reports()
    runs[0]["results"] = {}
    runs[0]["exitstatus"] = 3
    problems = shards.check(runs, ROOT, TABLE, 3)
    assert "shard 0: ran nothing (crashed or empty)" in problems
    assert "shard 0: pytest exited with 3" in problems


def test_a_different_collection_fails():
    runs = reports()
    runs[2]["inventory"] = INVENTORY[:-1]
    problems = shards.check(runs, ROOT, TABLE, 3)
    assert "shard 2: collected a different inventory" in problems


def test_a_tampered_selection_fails():
    runs = reports()
    moved = runs[0]["selected"].pop()
    runs[0]["results"].pop(moved)
    assert "shard 0: ran a different selection than planned" in shards.check(
        runs, ROOT, TABLE, 3
    )


def test_duplicate_and_empty_collections_fail():
    doubled = INVENTORY + INVENTORY[:1]
    assert f"DUPLICATE node ID {INVENTORY[0]} collected 2 times" in shards.check(
        reports(3, doubled), ROOT, TABLE, 3
    )
    assert "nothing collected" in shards.check(reports(1, []), ROOT, TABLE, 1)


def test_a_failure_hidden_by_exit_status_zero_fails():
    runs = reports()
    runs[0]["exitstatus"] = 1
    assert shards.check(runs, ROOT, TABLE, 3) == ["shard 0: pytest exited with 1"]


def test_durations_are_group_means():
    table = shards.durations_table(reports(), ROOT)
    assert table == {"fast": 1.0, "harness": 1.0, "slow": 1.0}


def test_cli_reports_the_failing_case_and_shard(tmp_path, capsys):
    runs = reports()
    failing = runs[2]["selected"][0]
    runs[2]["results"][failing]["outcome"] = "error"
    runs[2]["exitstatus"] = 1
    paths = []
    for run in runs:
        path = tmp_path / f"report-{run['shard']}.json"
        path.write_text(json.dumps(run))
        paths.append(str(path))
    table = tmp_path / "durations.json"
    table.write_text(json.dumps({"seconds_per_case": TABLE}))
    args = ["check", "--root", ROOT, "--durations", str(table), "--shards", "3"]
    assert shards.main(args + paths) == 1
    out = capsys.readouterr().out
    assert f"FAILED {failing} (shard 2)" in out
    assert "RESULT: FAIL" in out


SUITE = {
    "test_a.py": """
        import pytest

        def test_pass():
            pass

        def test_fail():
            assert False

        @pytest.mark.skip(reason="documented")
        def test_skip():
            pass

        @pytest.mark.parametrize("n", [1, 2, 3])
        def test_param(n):
            pass
        """,
}


def pytest_run(suite: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(CI_DIR)}
    # Its own empty configuration, not the repository's addopts.
    (suite / "pytest.ini").write_text("[pytest]\n")
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "shard_plugin", "-p", "no:cacheprovider"]
        + ["--rootdir", str(suite), "-c", str(suite / "pytest.ini"), *args],
        cwd=suite,
        env=env,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("workers", [[], ["-n", "2"]])
def test_plugin_runs_a_shard_and_reports_it(tmp_path, workers):
    suite = tmp_path / "suite"
    suite.mkdir()
    for name, body in SUITE.items():
        (suite / name).write_text(textwrap.dedent(body))
    inventory = tmp_path / "inventory.txt"
    run = pytest_run(suite, "--collect-only", "-q", f"--shard-inventory={inventory}")
    assert run.returncode == 0, run.stdout + run.stderr
    collected = inventory.read_text().splitlines()
    assert len(collected) == 6

    report_paths = []
    for k in range(2):
        plan = tmp_path / f"plan-{k}.json"
        report = tmp_path / f"report-{k}.json"
        shards.main(
            ["plan", "--root", ".", "--shards", "2", "--shard", str(k)]
            + ["--inventory", str(inventory), "--out", str(plan)]
        )
        pytest_run(suite, *workers, f"--shard-plan={plan}", f"--shard-report={report}")
        report_paths.append(report)
    runs = [json.loads(p.read_text()) for p in report_paths]

    assert shards.check(runs, ".", {}, 2) == [
        f"FAILED test_a.py::test_fail (shard {k})"
        for k, run in enumerate(runs)
        if "test_a.py::test_fail" in run["selected"]
    ]
    results = {n: r for run in runs for n, r in run["results"].items()}
    assert sorted(results) == sorted(collected)
    assert results["test_a.py::test_skip"]["outcome"] == "skipped"
    assert results["test_a.py::test_skip"]["reason"] == "documented"


def test_plugin_refuses_a_plan_naming_an_uncollected_test(tmp_path):
    suite = tmp_path / "suite"
    suite.mkdir()
    (suite / "test_a.py").write_text("def test_pass():\n    pass\n")
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"selected": ["test_a.py::test_gone"]}))
    run = pytest_run(suite, f"--shard-plan={plan}")
    assert run.returncode == 4
    assert "test_a.py::test_gone" in run.stderr
