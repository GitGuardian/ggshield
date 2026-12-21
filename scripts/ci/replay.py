#!/usr/bin/env python3
"""Replay recorded CI failures against the candidate planner and gate.

`inventory` reads the failed runs from the GitHub API once and records each failing head as a
case: its changed paths, failed jobs and steps, and the failing test IDs of their logs. `check`
replays the cases offline: it plans each one with plan_checks.py, maps every failure to the
candidate checks that run it, and asks ci_gate.py to judge a snapshot where those checks failed.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import ci_gate as gate
import plan_checks as pc


API = "https://api.github.com"
SCHEMA_VERSION = 1
ROOT = Path(__file__).resolve().parents[2]

# The CI runs of pull requests that failed on Dec 14-17, then a failed Packages run
INVENTORY = [
    50062326967,
    50057492255,
    50026814881,
    49974046504,
    49931347427,
    49925505272,
    49901678360,
    49899925947,
    49898910223,
    49889500172,
    49889210173,
    49839404868,
    49583960720,
    49581657305,
    49495057218,
    49893704723,
]

FAILED = ("failure", "timed_out")

# Failing test IDs, by the log format of the step that reports them
TEST_IDS = [
    re.compile(r"^\S+ (?:FAILED|ERROR) (\S+::\S+)", re.M),  # pytest
    re.compile(r"^\S+ +\[DIFF ?\] (\S+)", re.M),  # rust/tests/equivalence.py
    re.compile(r"^\S+ test (\S+) \.\.\. FAILED\r?$", re.M),  # cargo test
]

# Failures whose cause lies outside the change, by a marker of the job log
CAUSES = [
    ("external", "Docker Hub rate limit", re.compile(r"toomanyrequests")),
    (
        "external",
        "Docker image metadata unavailable",
        re.compile(r"failed to resolve source metadata"),
    ),
    (
        "external",
        "Docker Hub unavailable",
        re.compile(
            r"Error response from daemon: \S+ \"https://registry-1\.docker\.io/"
        ),
    ),
    (
        "external",
        "package mirror unavailable",
        re.compile(r"Mirror sync in progress|is temporarily unaccessible"),
    ),
    ("flaky", "mock API server did not start", re.compile(r"server did not start")),
]

# Steps the candidate also runs in other jobs: legacy job, step, candidate check IDs
MOVED = [
    (
        r"Build and Test \((windows-2022|ubuntu-22\.04), 3\.13\)",
        "Run contract tests (Rust)",
        r"ci/contract_shards/{0}/\d+",
    ),
    (
        r"AI hook equivalence \(Rust/Python\)",
        "Compare against the Python hook",
        r"ci/ai_hook_equivalence_shards/\d+",
    ),
    (r"Rust \(ubuntu-22\.04\)", "Lint", "ci/ai_hook_equivalence"),
    (r"Rust \(ubuntu-22\.04\)", "Test", "ci/ai_hook_equivalence"),
]

# Legacy jobs that pull requests skip: their failures surface on main, tags and releases
MAIN_ONLY = frozenset({"build_os_packages / Build packages (macos-15-intel)"})


class Budget(Exception):
    """The API budget of this run is spent: stop before the shared quota runs out."""


class Api:
    """Read-only GitHub API client that counts its calls and keeps a quota floor."""

    def __init__(self, repo: str, token: str, max_calls: int, keep_remaining: int):
        self.repo = repo
        self.token = token
        self.max_calls = max_calls
        self.keep_remaining = keep_remaining
        self.calls = 0

    def _open(self, url: str):
        if self.calls >= self.max_calls:
            raise Budget(f"spent the {self.max_calls} API calls of this run")
        self.calls += 1
        request = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        response = urllib.request.build_opener(_NoRedirect).open(request, timeout=60)
        remaining = response.headers.get("X-RateLimit-Remaining")
        if remaining is not None and int(remaining) < self.keep_remaining:
            raise Budget(
                f"{remaining} API calls left, under the floor of {self.keep_remaining}"
            )
        return response

    def json(self, path: str) -> Any:
        with self._open(f"{API}/{path}") as response:
            return json.load(response)

    def log(self, job_id: int) -> str:
        """A job log. GitHub redirects to storage, which must not receive the token."""
        try:
            self._open(f"{API}/repos/{self.repo}/actions/jobs/{job_id}/logs").close()
            raise RuntimeError(f"job {job_id}: expected a redirect to the log")
        except urllib.error.HTTPError as err:
            if err.code != 302:
                raise
            location = err.headers["Location"]
        with urllib.request.urlopen(location, timeout=120) as response:
            return response.read().decode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def token() -> str:
    value = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if value:
        return value
    result = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True)
    if result.returncode != 0 or not result.stdout.strip():
        sys.exit("set GH_TOKEN or log in with gh")
    return result.stdout.strip()


def test_ids(log: str) -> List[str]:
    return sorted({m for pattern in TEST_IDS for m in pattern.findall(log)})


def cause(log: str) -> Tuple[str, Optional[str]]:
    for kind, label, pattern in CAUSES:
        if pattern.search(log):
            return kind, label
    return "reproducible", None


def failed_step_lines(log: str, steps: List[dict]) -> str:
    """The log lines of the failed steps, by their timestamps; the whole log without one."""
    windows = [
        (s["started_at"][:19], s["completed_at"][:19])
        for s in steps
        if s["conclusion"] in FAILED and s.get("started_at") and s.get("completed_at")
    ]
    if not windows:
        return log
    return "\n".join(
        line
        for line in log.lstrip("\ufeff").splitlines()
        if any(start <= line[:19] <= end for start, end in windows)
    )


def cached_log(api: Api, cache: Path, job_id: int) -> str:
    path = cache / f"{job_id}.log"
    if not path.exists():
        cache.mkdir(parents=True, exist_ok=True)
        path.write_text(api.log(job_id), encoding="utf-8")
    return path.read_text(encoding="utf-8")


def git(git_dir: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(git_dir), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def ensure_commit(git_dir: Path, sha: str) -> None:
    if subprocess.run(["git", "-C", str(git_dir), "cat-file", "-e", sha]).returncode:
        git(git_dir, "fetch", "--no-tags", "--quiet", "origin", sha)


def find_pr(api: Api, repo: str, run: dict) -> dict:
    """The pull request of a run: listed on the run, else the newest one of its head branch."""
    own = [p for p in run["pull_requests"] if p["base"]["repo"]["url"].endswith(repo)]
    if own:
        return api.json(f"repos/{repo}/pulls/{own[0]['number']}")
    owner = run["head_repository"]["owner"]["login"]
    head = urllib.parse.quote(f"{owner}:{run['head_branch']}", safe="")
    pulls = api.json(f"repos/{repo}/pulls?state=all&head={head}&per_page=100")
    pulls = [p for p in pulls if p["created_at"] <= run["created_at"]]
    if not pulls:
        raise RuntimeError(f"run {run['id']}: no pull request for {run['head_branch']}")
    return max(pulls, key=lambda p: p["created_at"])


def failures(api: Api, repo: str, run: dict, cache: Path) -> List[dict]:
    jobs = api.json(
        f"repos/{repo}/actions/runs/{run['id']}/attempts/1/jobs?per_page=100"
    )["jobs"]
    result = []
    for job in jobs:
        if job["conclusion"] not in FAILED:
            continue
        log = failed_step_lines(cached_log(api, cache, job["id"]), job["steps"])
        kind, marker = cause(log)
        result.append(
            {
                "workflow": gate.workflow_of(run),
                "run_id": run["id"],
                "job_id": job["id"],
                "job": job["name"],
                "steps": [s["name"] for s in job["steps"] if s["conclusion"] in FAILED],
                "tests": test_ids(log),
                "cause": kind,
                "marker": marker,
            }
        )
    return result


def record_case(api: Api, repo: str, run_id: int, git_dir: Path, cache: Path) -> dict:
    run = api.json(f"repos/{repo}/actions/runs/{run_id}")
    pr = find_pr(api, repo, run)
    head = run["head_sha"]
    ensure_commit(git_dir, head)
    # The base of the pull request's last update: unlike the base branch, it never holds
    # the head, even once the pull request is fast-forwarded into it
    base = pr["base"]["sha"]
    ensure_commit(git_dir, base)
    merge_base, changes = pc.read_diff(git_dir, pc.Context(base=base, head=head))
    found = []
    others = api.json(
        f"repos/{repo}/actions/runs?head_sha={head}&event=pull_request&per_page=100"
    )["workflow_runs"]
    for other in sorted(others, key=lambda r: r["id"]):
        # A run re-run to success keeps its failed first attempt
        if (
            other["id"] == run_id
            or other["conclusion"] in FAILED
            or other["run_attempt"] > 1
        ):
            found += failures(api, repo, other, cache)
    return {
        "run_id": run_id,
        "url": run["html_url"],
        "created_at": run["created_at"],
        "pr": pr["number"],
        "head_repo": run["head_repository"]["full_name"],
        "trust": "same-repo" if run["head_repository"]["full_name"] == repo else "fork",
        "base": base,
        "head": head,
        "merge_base": merge_base,
        "changes": [
            [c.status, c.path] + ([c.old_path] if c.old_path else []) for c in changes
        ],
        "failures": found,
    }


def to_changes(case: dict) -> List[pc.Change]:
    return [
        pc.Change(c[0], c[1], c[2] if len(c) > 2 else None) for c in case["changes"]
    ]


def plan_case(case: dict, narrowest: bool = False) -> dict:
    """The candidate plan. The narrowest one reuses every check whose inputs did not change."""
    ctx = pc.Context(
        base=case["base"],
        head=case["head"],
        number=case["pr"],
        trust=case["trust"],
    )
    evidence = None
    if narrowest:
        evidence = {
            c.id: {
                "conclusion": "success",
                "trusted": True,
                "policy_version": pc.POLICY_VERSION,
                "input_digest": "unchanged",
                # Not 0: the gate fails a reuse whose evidence names no run
                "run_id": 1,
            }
            for c in pc.CHECKS
        }
    return pc.plan(
        ctx,
        to_changes(case),
        merge_base=case["merge_base"],
        evidence=evidence,
        digest_of=(lambda check: "unchanged") if narrowest else None,
    )


def owners(failure: dict, plan: dict) -> List[str]:
    """The candidate checks that run what failed: the same job, and jobs that also run its step."""
    workflow = failure["workflow"]
    ids = []
    for check in plan["checks"]:
        pattern = gate.job_name(check["id"])
        if check["workflow"] == workflow and pattern:
            if gate.name_matches(failure["job"], pattern):
                ids.append(check["id"])
    for job_re, step, target in MOVED:
        match = re.fullmatch(job_re, failure["job"])
        if match and step in failure["steps"]:
            regex = target.format(*(re.escape(g) for g in match.groups()))
            ids += [c["id"] for c in plan["checks"] if re.fullmatch(regex, c["id"])]
    return ids


def verdict(failure: dict, plan: dict) -> Tuple[bool, str]:
    """Whether the plan runs a check that would see this failure, and why."""
    ids = owners(failure, plan)
    if not ids:
        if failure["job"] in MAIN_ONLY:
            return False, "runs on main, tags and releases only"
        return False, "no candidate check runs this job"
    decisions = {c["id"]: c["decision"] for c in plan["checks"]}
    running = [i for i in ids if decisions[i] == "run"]
    if running:
        return True, f"runs {running[0]}" + (
            f" (+{len(running) - 1})" if len(running) > 1 else ""
        )
    return False, "; ".join(f"{i} {decisions[i]}" for i in ids)


def _concrete(pattern: str) -> str:
    # A trailing `*` stands for the matrix values the check ID omits
    return pattern[:-1] + "replay)" if pattern.endswith("*") else pattern


def snapshot(case: dict, plan: dict, failing: Sequence[str]) -> dict:
    """What the candidate workflows report when exactly the `failing` checks fail."""
    runs, jobs = [], {}
    planned = [c for c in plan["checks"] if c["decision"] == "run"]
    for number, workflow in enumerate(sorted({c["workflow"] for c in planned}), 1):
        run_jobs = [
            {
                "name": _concrete(gate.job_name(c["id"]) or c["id"]),
                "status": "completed",
                "conclusion": "failure" if c["id"] in failing else "success",
                "html_url": None,
            }
            for c in planned
            if c["workflow"] == workflow
        ]
        failed = any(j["conclusion"] == "failure" for j in run_jobs)
        runs.append(
            {
                "id": number,
                "name": workflow,
                "path": f".github/workflows/{workflow}",
                "event": "pull_request",
                "head_sha": case["head"],
                "status": "completed",
                "conclusion": "failure" if failed else "success",
                "run_number": 1,
                "run_attempt": 1,
                "html_url": None,
                "created_at": case["created_at"],
                "head_repository": {"full_name": case["head_repo"]},
            }
        )
        jobs[str(number)] = run_jobs
    return {
        "pull_request": {
            "number": case["pr"],
            "draft": False,
            "head": {"sha": case["head"], "repo": {"full_name": case["head_repo"]}},
            "labels": [],
        },
        "runs": runs,
        "jobs": jobs,
        "label_events": [],
    }


def replay(case: dict, narrowest: bool = False) -> dict:
    plan = plan_case(case, narrowest)
    rows = []
    failing = set()
    for failure in case["failures"]:
        caught, why = verdict(failure, plan)
        ids = owners(failure, plan)
        failing.update(ids)
        rows.append(dict(failure, caught=caught, why=why, owners=ids))
    judged = gate.evaluate(plan, snapshot(case, plan, sorted(failing)))
    red = {e["id"] for e in judged["entries"] if e["result"] == gate.FAIL}
    return {"plan": plan, "rows": rows, "gate": judged["state"], "red": sorted(red)}


# Deterministic faults on a passing replay: none of them may leave the gate green.
def _drop(match: Callable[[dict], bool]) -> Callable[[dict, dict], None]:
    def fault(plan: dict, snap: dict) -> None:
        for run_id, run_jobs in snap["jobs"].items():
            snap["jobs"][run_id] = [j for j in run_jobs if not match(j)]

    return fault


def _duplicate(plan: dict, snap: dict) -> None:
    first = next(iter(snap["jobs"]))
    snap["jobs"][first].append(dict(snap["jobs"][first][0]))


def _stale_plan(plan: dict, snap: dict) -> None:
    plan["head"] = "0" * 40


def _fork_ran_secret_job(plan: dict, snap: dict) -> None:
    for check in plan["checks"]:
        if check["id"] == "ci/functest_api":
            check.update(decision="inapplicable", reason="fork PR")
    for run_jobs in snap["jobs"].values():
        for job in run_jobs:
            if job["name"] == "Functional tests (API)":
                job["conclusion"] = "failure"


def _label_after_run(plan: dict, snap: dict) -> None:
    snap["label_events"].append(
        {
            "label": "skip-changelog",
            "actor": "someone",
            "created_at": "9999-12-31T00:00:00Z",
        }
    )


def _unknown_diff(plan: dict, snap: dict) -> None:
    full = pc.plan(
        pc.Context(base=plan["base"], head=plan["head"], trust=plan["trust"]), None
    )
    plan.clear()
    plan.update(full)


def _two_workflows_fail(plan: dict, snap: dict) -> None:
    for run_jobs in list(snap["jobs"].values())[:2]:
        run_jobs[-1]["conclusion"] = "failure"


def _cancelled(plan: dict, snap: dict) -> None:
    snap["jobs"][next(iter(snap["jobs"]))][0]["conclusion"] = "cancelled"


FAULTS: Dict[str, Callable[[dict, dict], None]] = {
    "missing shard": _drop(
        lambda j: j["name"].startswith("Contract shard (windows-2022, 0/")
    ),
    "uncovered platform": _drop(lambda j: "windows" in j["name"]),
    "duplicate job": _duplicate,
    "stale plan": _stale_plan,
    "fork job that should not run failed": _fork_ran_secret_job,
    "label change after the run": _label_after_run,
    "unknown diff": _unknown_diff,
    "failures in two workflows": _two_workflows_fail,
    "cancelled job": _cancelled,
}


def inject(case: dict, fault: str, narrowest: bool = False) -> str:
    """The gate state after one fault on an otherwise passing replay."""
    plan = plan_case(case, narrowest)
    snap = snapshot(case, plan, [])
    FAULTS[fault](plan, snap)
    return gate.evaluate(plan, snap)["state"]


def check_live(case: dict, git_dir: Path) -> None:
    """Fail when the recorded paths are not the live diff of the case."""
    ensure_commit(git_dir, case["head"])
    merge_base, changes = pc.read_diff(
        git_dir, pc.Context(base=case["base"], head=case["head"])
    )
    live = [[c.status, c.path] + ([c.old_path] if c.old_path else []) for c in changes]
    if merge_base != case["merge_base"] or live != case["changes"]:
        raise SystemExit(f"run {case['run_id']}: the recorded diff differs from git")


def report(fixture: dict, root: Path = ROOT) -> Tuple[str, bool]:
    """The replay table, and whether every reproducible failure was caught."""
    lines = [
        f"{'run':<12}{'job':<44}{'cause':<14}{'tests':>5}  {'plan':<8}{'narrowest':<10}"
    ]
    ok = True
    gates = []
    for case in fixture["cases"]:
        current, narrow = replay(case), replay(case, narrowest=True)
        reused = sum(c["decision"] == "reuse" for c in narrow["plan"]["checks"])
        gates.append(
            f"  {case['run_id']}  {current['plan']['mode']:<7}{reused:>3} reused"
            f"  {current['gate']} / {narrow['gate']}"
        )
        for row, nrow in zip(current["rows"], narrow["rows"]):
            expected = row["cause"] == "reproducible" and row["job"] not in MAIN_ONLY
            if expected and not (row["caught"] and nrow["caught"]):
                ok = False
            lines.append(
                f"{row['run_id']:<12}{row['job'][:43]:<44}{row['cause']:<14}"
                f"{len(row['tests']):>5}  {'caught' if row['caught'] else 'MISSED':<8}"
                f"{'caught' if nrow['caught'] else 'MISSED':<10}"
                + ("" if row["caught"] and nrow["caught"] else f"  {nrow['why']}")
            )
        # A caught failure is a failing job in the snapshot: the gate must see it
        for result in (current, narrow):
            if any(r["caught"] for r in result["rows"]) and result["gate"] != "failure":
                ok = False
    lines.append("")
    lines.append(
        "Gate on each replay (expected failure once a failure is caught): plan / narrowest"
    )
    lines += gates
    lines.append("")
    lines.append("Faults on a passing replay (expected never success)")
    for fault in FAULTS:
        states = sorted(
            {
                inject(case, fault, narrowest)
                for case in fixture["cases"]
                for narrowest in (False, True)
            }
        )
        if "success" in states:
            ok = False
        lines.append(f"  {fault:<40}{', '.join(states)}")
    by_cause: Dict[str, int] = {}
    for case in fixture["cases"]:
        for failure in case["failures"]:
            key = failure["cause"] + (
                f" ({failure['marker']})" if failure["marker"] else ""
            )
            by_cause[key] = by_cause.get(key, 0) + 1
    lines.append("")
    lines.append("Failures by cause, never dropped")
    lines += [f"  {n:>3}  {key}" for key, n in sorted(by_cause.items())]
    gone = missing_tests(fixture, root)
    lines.append("")
    lines.append(f"Failing test files no longer in the tree: {len(gone)}")
    lines += [f"  {test}" for test in gone]
    return "\n".join(lines), ok


def missing_tests(fixture: dict, root: Path) -> List[str]:
    """Recorded pytest failures whose file is gone: replaying the case would not run them."""
    return sorted(
        {
            test
            for case in fixture["cases"]
            for failure in case["failures"]
            for test in failure["tests"]
            if "::" in test and not (root / test.split("::")[0]).exists()
        }
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    inv = sub.add_parser("inventory", help="record the cases from the GitHub API")
    inv.add_argument("--repo", default="GitGuardian/ggshield")
    inv.add_argument("--runs", type=int, nargs="*", default=INVENTORY)
    inv.add_argument("--git-dir", type=Path, default=Path("."))
    inv.add_argument(
        "--cache", type=Path, required=True, help="log cache, outside the repo"
    )
    inv.add_argument("--output", type=Path, required=True)
    inv.add_argument("--max-calls", type=int, default=300)
    inv.add_argument("--keep-remaining", type=int, default=1000)
    chk = sub.add_parser("check", help="replay the recorded cases offline")
    chk.add_argument("fixture", type=Path)
    chk.add_argument(
        "--live",
        type=Path,
        metavar="GIT_DIR",
        help="also compare each recorded diff with git",
    )
    args = parser.parse_args(argv)

    if args.command == "inventory":
        api = Api(args.repo, token(), args.max_calls, args.keep_remaining)
        cases = []
        try:
            for run_id in args.runs:
                cases.append(
                    record_case(api, args.repo, run_id, args.git_dir, args.cache)
                )
                print(
                    f"run {run_id}: {len(cases[-1]['failures'])} failed jobs",
                    file=sys.stderr,
                )
        except Budget as err:
            print(f"stopped after {len(cases)} cases: {err}", file=sys.stderr)
            return 2
        fixture = {
            "schema_version": SCHEMA_VERSION,
            "repo": args.repo,
            "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cases": cases,
        }
        args.output.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
        print(f"{api.calls} API calls", file=sys.stderr)
        return 0

    fixture = json.loads(args.fixture.read_text(encoding="utf-8"))
    if args.live:
        for case in fixture["cases"]:
            check_live(case, args.live)
    text, ok = report(fixture)
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
