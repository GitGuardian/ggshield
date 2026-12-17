"""Whole contract test sessions, with and without --per-case-setup, on copies of
real tests: a broken expectation fails its own test only, in any order."""

import random
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict

import pytest

from tests.conftest import ROOT_DIR


CONTRACT_DIR = ROOT_DIR / "tests" / "contract"

# Tests that pass with both implementations on every OS
API_CASE = CONTRACT_DIR / "quota" / "json_output"  # one API call
WRITE_CASE = CONTRACT_DIR / "config_set" / "instance"  # sets it in {{home}}
READ_CASE = CONTRACT_DIR / "config_get" / "instance_not_set"  # reads it


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, (path, old)
    path.write_text(text.replace(old, new), encoding="utf-8")


def _make_suite(root: Path) -> Dict[str, str]:
    """Copies of the real tests, some broken on purpose; name -> outcome."""
    expected = {}
    for name in ("quota_ok", "quota_again_ok"):
        shutil.copytree(API_CASE, root / name)
        expected[name] = "passed"
    # A read after the write fails if the write leaked into its sandbox
    shutil.copytree(WRITE_CASE, root / "write_ok")
    expected["write_ok"] = "passed"
    for name in ("read_ok", "read_again_ok"):
        shutil.copytree(READ_CASE, root / name)
        expected[name] = "passed"
    for name in ("wrong_exit_code", "wrong_output", "missing_call", "unexpected_call"):
        shutil.copytree(API_CASE, root / name)
        expected[name] = "failure"
    _edit(
        root / "wrong_exit_code/expected/expected.yaml", "exit_code: 0", "exit_code: 1"
    )
    _edit(root / "wrong_output/expected/stdout.json", "1200", "1201")
    # An answer for a request the command never sends
    calls = root / "missing_call/api_calls.yaml"
    text = calls.read_text(encoding="utf-8")
    _edit(
        calls,
        "calls:\n",
        "calls:\n" + text.split("calls:\n", 1)[1].replace("/v1/quotas", "/v1/health"),
    )
    # No answer for the request the command sends
    (root / "unexpected_call/api_calls.yaml").write_text(
        "calls: []\n", encoding="utf-8"
    )
    return expected


def _run_session(root: Path, order, options, junit: Path) -> Dict[str, str]:
    subprocess.run(
        [
            sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-n", "0",
            "-p", "tests.conftest", "-p", "tests.contract.conftest",
            f"--junitxml={junit}", *options, *(str(root / name) for name in order),
        ],
        cwd=ROOT_DIR,
        capture_output=True,
        check=False,
    )  # fmt: skip
    outcomes = {}
    for case in ET.parse(junit).iter("testcase"):
        outcome = "passed"
        for kind in ("failure", "error", "skipped"):
            if case.find(kind) is not None:
                outcome = kind
        outcomes[case.get("name")] = outcome
    return outcomes


@pytest.mark.parametrize("per_case_setup", [False, True], ids=["shared", "per-case"])
def test_broken_expectations_fail_their_own_test_only(
    pytestconfig: pytest.Config, tmp_path: Path, per_case_setup: bool
) -> None:
    """
    GIVEN copies of real tests, some with a wrong exit code, a wrong output, an
    API call never made or a request without answer
    WHEN they run in one session, in a random order then in the reverse one
    THEN exactly the broken ones fail
    """
    impl = pytestconfig.getoption("--impl")
    if impl is None:
        pytest.skip("runs ggshield: needs --impl")
    options = [f"--impl={impl}", f"--rust-bin={pytestconfig.getoption('--rust-bin')}"]
    if per_case_setup:
        options.append("--per-case-setup")
    suite = tmp_path / "suite"
    suite.mkdir()
    expected = _make_suite(suite)

    order = sorted(expected)
    random.shuffle(order)
    for run, names in enumerate((order, order[::-1])):
        outcomes = _run_session(suite, names, options, tmp_path / f"{run}.xml")
        assert outcomes == expected, f"order: {names}"
