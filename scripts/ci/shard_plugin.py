"""Pytest plugin for shards.py: run one shard and record every result.

Load it with ``-p shard_plugin`` and ``scripts/ci`` on PYTHONPATH (pytest-xdist
workers inherit both):

- ``--shard-inventory FILE`` (with ``--collect-only``) writes the collected
  node IDs, one per line.
- ``--shard-plan FILE`` runs only the node IDs the plan selects. A selected ID
  that is not collected is a usage error, so nothing is dropped silently.
- ``--shard-report FILE`` writes the plan and the outcome and duration of
  every test that reported, for ``shards.py check``.
"""

import json
from pathlib import Path
from typing import Dict, List

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("shard", "CI shards (scripts/ci/shards.py)")
    group.addoption("--shard-inventory", help="Write the collected node IDs here.")
    group.addoption("--shard-plan", help="Run only the node IDs this plan selects.")
    group.addoption("--shard-report", help="Write the plan and the results here.")


def _is_worker(config: pytest.Config) -> bool:
    return hasattr(config, "workerinput")


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(
    config: pytest.Config, items: List[pytest.Item]
) -> None:
    inventory = config.getoption("--shard-inventory")
    if inventory and not _is_worker(config):
        Path(inventory).write_text(
            "".join(f"{item.nodeid}\n" for item in items), encoding="utf-8"
        )
    plan = config.getoption("--shard-plan")
    if not plan:
        return
    selected = json.loads(Path(plan).read_text(encoding="utf-8"))["selected"]
    wanted = set(selected)
    missing = wanted - {item.nodeid for item in items}
    if missing:
        raise pytest.UsageError(
            f"{len(missing)} planned test(s) not collected, e.g. {sorted(missing)[0]}"
        )
    config.hook.pytest_deselected(
        items=[item for item in items if item.nodeid not in wanted]
    )
    items[:] = [item for item in items if item.nodeid in wanted]


class _Recorder:
    def __init__(self) -> None:
        self.results: Dict[str, dict] = {}

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        entry = self.results.setdefault(
            report.nodeid, {"outcome": "passed", "duration": 0.0}
        )
        entry["duration"] = round(entry["duration"] + report.duration, 3)
        if report.failed:
            entry["outcome"] = "failed" if report.when == "call" else "error"
        elif report.skipped and entry["outcome"] == "passed":
            if hasattr(report, "wasxfail"):
                entry["outcome"] = "xfailed"
            else:
                entry["outcome"] = "skipped"
                # A skip's longrepr is (path, line, "Skipped: <reason>").
                entry["reason"] = str(report.longrepr[2]).replace("Skipped: ", "", 1)
        elif report.when == "call" and hasattr(report, "wasxfail"):
            entry["outcome"] = "xpassed"


def pytest_configure(config: pytest.Config) -> None:
    if config.getoption("--shard-report") and not _is_worker(config):
        config.pluginmanager.register(_Recorder(), "shard-recorder")


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    config = session.config
    path = config.getoption("--shard-report")
    recorder = config.pluginmanager.get_plugin("shard-recorder")
    if not path or recorder is None:
        return
    plan = config.getoption("--shard-plan")
    report = json.loads(Path(plan).read_text(encoding="utf-8")) if plan else {}
    report["exitstatus"] = int(exitstatus)
    report["results"] = recorder.results
    Path(path).write_text(json.dumps(report, indent=1, sort_keys=True), "utf-8")
