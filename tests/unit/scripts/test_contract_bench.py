import sys
from pathlib import Path

import contract_bench


JUNIT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite>
<testcase classname="tests.contract.quota" name="ok" time="0.5"/>
<testcase classname="tests.contract.quota" name="broken" time="0.7">
<failure>Contract test failed: x
Sandbox kept at: {sandbox}
Setup step failed in {sandbox}/work: stdout differs</failure></testcase>
<testcase classname="tests.contract.quota" name="windows_only" time="0">
<skipped/></testcase>
</testsuite></testsuites>
"""


def _junit(tmp_path: Path, name: str, sandbox: str) -> Path:
    path = tmp_path / name
    path.write_text(JUNIT.format(sandbox=sandbox))
    return path


def test_runs_compare_without_sandbox_paths(tmp_path: Path) -> None:
    """
    GIVEN two runs with the same outcomes, failing in sandboxes of other paths
    (each mode, each OS)
    WHEN they are compared, then compared with a run where a test passes
    THEN only the changed outcome is reported
    """
    first = contract_bench.read_junit(
        _junit(tmp_path, "a.xml", "/tmp/pytest-of-ci/pytest-3/popen-gw1/quota-ok0")
    )
    second = contract_bench.read_junit(
        _junit(
            tmp_path,
            "b.xml",
            "C:\\Temp\\pytest-of-ci\\pytest-4\\popen-gw0\\sandboxes0\\quota-ok-7",
        )
    )
    third = dict(second)
    third["tests.contract.quota::broken"] = ("passed", 0.5, "")

    assert contract_bench.parity({"shared": [first], "per-case": [second]}) == []
    assert contract_bench.parity({"shared": [first], "per-case": [third]}) == [
        "per-case#1 vs shared#1: tests.contract.quota::broken failure vs passed"
    ]


def test_summary_counts_executed_tests_only(tmp_path: Path) -> None:
    """
    GIVEN a run of two executed tests and a skipped one, using 3 s of CPU
    WHEN it is summarized
    THEN costs are per executed test
    """
    results = contract_bench.read_junit(_junit(tmp_path, "a.xml", "/tmp/a"))
    row = contract_bench.summarize({"cpu": 3.0, "wall": 2.0}, results)

    assert row["cases"] == 2
    assert row["cpu_per_case"] == 1.5
    assert row["outcomes"]["skipped"] == 1


def test_cpu_of_child_processes_is_measured(tmp_path: Path) -> None:
    """
    GIVEN a command whose child process burns CPU
    WHEN it is run measured
    THEN its CPU time is counted (a Job Object on Windows, rusage elsewhere)
    """
    burn = "import time; t = time.process_time()\nwhile time.process_time() - t < 0.3: pass"
    child = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {burn!r}])"
    code, wall, cpu, processes = contract_bench.run_measured(
        [sys.executable, "-c", child], tmp_path / "log"
    )

    assert code == 0
    assert cpu >= 0.25
    assert wall >= 0.25
    if sys.platform == "win32":
        assert processes >= 2
    else:
        assert processes is None


def test_run_without_results_does_not_read_an_older_file(
    tmp_path: Path, monkeypatch
) -> None:
    """
    GIVEN an output folder with the junit file of an earlier run
    WHEN pytest stops before writing its own
    THEN the run is reported as missing, not with the earlier results
    """
    _junit(tmp_path, "shared-w0-r1.xml", "/tmp/a")
    monkeypatch.setattr(
        contract_bench, "run_measured", lambda command, log: (2, 0.1, 0.1, None)
    )

    code = contract_bench.main(
        [
            "--impl=python",
            "--workers=0",
            "--repeat=1",
            "--modes=shared",
            f"--out={tmp_path}",
        ]
    )

    assert code == 1
    assert "shared-w0-r1: no results" in (tmp_path / "summary.md").read_text()
