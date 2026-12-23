#!/usr/bin/env python3
"""Measure GitHub Actions PR feedback time for ggshield.

`collect` reads workflow runs, jobs and steps through the GitHub REST API (read-only) into a
JSON snapshot. `report` turns a snapshot into the baseline numbers. See scripts/README.md.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple


API = "https://api.github.com"
WORKFLOWS = [
    "CI",
    "Packages",
    "wheels",
    "Rust",
    "Performance benchmark",
    "Changelog check",
]
# Read only for the required checks they report on pull requests.
REPORTING_WORKFLOWS = ["Docker unstable"]
# The filtered runs listing returns at most this many results per query.
SEARCH_CAP = 1000
MATCHED_LAUNCH_WINDOW_S = 30
RETRIES = 5
FAILURES = ("failure", "timed_out")
# The commit status of the candidate gate (ci_gate.py), in shadow mode
GATE_CONTEXT = "CI passed"
# The required checks the gate replaces. Branch protection requires the gate itself, so the
# report compares the gate with this fixed set, and snapshots of any day time the same checks.
LEGACY_CHECKS = (
    "Lint package",
    "Build and Test (windows-2022, 3.9)",
    "Test GitHub action for `secret scan`",
    "check-changelog",
    "Build and Test (ubuntu-22.04, 3.9)",
    "Build and Test (ubuntu-22.04, 3.10)",
    "Build and Test (ubuntu-22.04, 3.11)",
    "Build and Test (ubuntu-22.04, 3.12)",
    "Push Docker image to Docker Hub and GitHub Packages",
)
PLANNER = "scripts/ci/plan_checks.py"
MONITOR = ".github/workflows/ci-monitor.yml"
# A rise above this fraction over the baseline window is a regression
REGRESSION = 0.20
# Conclusions that satisfy a required check; any other blocks the merge
PASSING = ("success", "skipped", "neutral")

# (data, next page URL) for one GET
Transport = Callable[[str], Tuple[Any, Optional[str]]]

CHANGE_TYPES: List[Tuple[str, str]] = [
    ("changelog", r"^(changelog\.d/|CHANGELOG\.md$)"),
    ("dependencies", r"^(pyproject\.toml|uv\.lock|rust/Cargo\.(toml|lock))$"),
    (
        "packaging",
        r"^(hatch_build\.py|Dockerfile|docker/|actions/|scripts/(build-os-packages|smoke-test-wheel|chocolatey)"
        r"|\.github/actions/build-wheel/)",
    ),
    ("ci", r"^\.github/"),
    ("rust", r"^rust/"),
    ("tests", r"^tests/"),
    ("docs", r"(^doc/|\.md$)"),
    ("python", r"^ggshield/"),
]


def github_transport(keep_remaining: int = 0) -> Transport:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        token = subprocess.run(
            ["gh", "auth", "token"], capture_output=True, text=True, check=True
        ).stdout.strip()
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    def get(url: str) -> Tuple[Any, Optional[str]]:
        if url.startswith("/"):
            url = API + url
        for attempt in range(RETRIES + 1):
            try:
                with urllib.request.urlopen(
                    urllib.request.Request(url, headers=headers), timeout=60
                ) as resp:
                    match = re.search(
                        r'<([^>]+)>;\s*rel="next"', resp.headers.get("Link") or ""
                    )
                    data = json.load(resp)
                    pause = floor_delay(resp.headers, keep_remaining)
                if pause:
                    print(
                        f"pausing {pause:.0f}s to keep {keep_remaining} API calls",
                        file=sys.stderr,
                    )
                    time.sleep(pause)
                return data, match.group(1) if match else None
            except urllib.error.HTTPError as err:
                wait = retry_delay(err, attempt)
                if wait is None or attempt == RETRIES:
                    raise
            except urllib.error.URLError:
                if attempt == RETRIES:
                    raise
                wait = 2**attempt * 5
            time.sleep(wait)
        raise AssertionError("unreachable")

    return get


def floor_delay(headers: Any, keep_remaining: int) -> Optional[float]:
    """Seconds to wait for the rate limit reset once fewer than keep_remaining calls are left."""
    remaining = headers.get("X-RateLimit-Remaining")
    if remaining is None or int(remaining) >= keep_remaining:
        return None
    # At least a minute: a clock ahead of GitHub's would otherwise spend the floor 1s at a time
    return max(float(headers.get("X-RateLimit-Reset", 0)) - time.time() + 1, 60)


def retry_delay(err: urllib.error.HTTPError, attempt: int) -> Optional[float]:
    """Seconds to wait before retrying a rate-limited or 5xx response, None for other errors."""
    if err.headers.get("Retry-After"):
        return float(err.headers["Retry-After"])
    if err.code == 403 and err.headers.get("X-RateLimit-Remaining") == "0":
        return max(float(err.headers.get("X-RateLimit-Reset", 0)) - time.time(), 0) + 1
    if err.code == 429 or err.code >= 500:
        return 2**attempt * 5
    return None


def paginate(get: Transport, url: str, key: Optional[str] = None) -> Iterator[Any]:
    next_url: Optional[str] = url
    while next_url:
        data, next_url = get(next_url)
        yield from (data[key] if key else data)


def parse_time(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def format_time(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_bound(value: str) -> datetime:
    """Accept YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ."""
    if len(value) == 10:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return parse_time(value)


def classify(files: List[str]) -> List[str]:
    types = set()
    for name in files:
        kind = next(
            (kind for kind, pattern in CHANGE_TYPES if re.search(pattern, name)),
            "other",
        )
        if kind != "changelog":
            types.add(kind)
    return sorted(types) or ["changelog"]


def list_runs(
    get: Transport, repo: str, since: datetime, until: datetime
) -> List[Dict[str, Any]]:
    """Runs created in [since, until), one query per day so no query hits the search cap."""
    runs: Dict[int, Dict[str, Any]] = {}
    start = since
    while start < until:
        end = min(start + timedelta(days=1), until)
        # A page can repeat a run when runs created meanwhile shift the listing
        runs.update((run["id"], run) for run in runs_created(get, repo, start, end))
        start = end
    return list(runs.values())


def runs_created(
    get: Transport, repo: str, start: datetime, end: datetime
) -> Iterator[Dict[str, Any]]:
    """Runs created in [start, end), halving the window while a query hits the search cap."""
    created = f"{format_time(start)}..{format_time(end - timedelta(seconds=1))}"
    first, next_url = get(f"/repos/{repo}/actions/runs?per_page=100&created={created}")
    if first["total_count"] >= SEARCH_CAP:
        half = timedelta(seconds=(end - start).total_seconds() // 2)
        if not half:
            raise SystemExit(
                f"{first['total_count']} runs for {created}: over the API cap in one second"
            )
        print(
            f"{first['total_count']} runs for {created}: over the API cap, splitting",
            file=sys.stderr,
        )
        yield from runs_created(get, repo, start, start + half)
        yield from runs_created(get, repo, start + half, end)
        return
    yield from first["workflow_runs"]
    if next_url:
        yield from paginate(get, next_url, "workflow_runs")


def compact_job(job: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": job["id"],
        "name": job["name"],
        "attempt": job["run_attempt"],
        "status": job["status"],
        "conclusion": job["conclusion"],
        "created_at": job["created_at"],
        "started_at": job["started_at"],
        "completed_at": job["completed_at"],
        "labels": job["labels"],
        "runner": job["runner_name"],
        "url": job["html_url"],
        "steps": [
            {
                k: step[k]
                for k in ("number", "name", "conclusion", "started_at", "completed_at")
            }
            for step in job.get("steps") or []
        ],
    }


def collect(
    get: Transport, repo: str, since: datetime, until: datetime, threads: int = 8
) -> Dict[str, Any]:
    runs = [
        r
        for r in list_runs(get, repo, since, until)
        if r["name"] in WORKFLOWS + REPORTING_WORKFLOWS
    ]
    print(f"{len(runs)} workflow runs in scope, fetching jobs", file=sys.stderr)

    pulls: Dict[str, Dict[str, Any]] = {}
    # (head repo, head branch) -> [(PR created_at, number)]: branch names get reused
    by_head: Dict[Tuple[str, str], List[Tuple[str, int]]] = {}
    for pr in paginate(
        get, f"/repos/{repo}/pulls?state=all&sort=updated&direction=desc&per_page=100"
    ):
        head_repo = (pr["head"].get("repo") or {}).get("full_name") or ""
        key = (head_repo, pr["head"]["ref"])
        by_head.setdefault(key, []).append((pr["created_at"], pr["number"]))
        pulls[str(pr["number"])] = {
            "fork": head_repo != repo,
            "draft": pr["draft"],
            "labels": [label["name"] for label in pr["labels"]],
            "url": pr["html_url"],
        }
        if parse_time(pr["updated_at"]) < since:
            break

    def fetch_jobs(run: Dict[str, Any]) -> List[Dict[str, Any]]:
        url = f"/repos/{repo}/actions/runs/{run['id']}/jobs?filter=all&per_page=100"
        try:
            return [compact_job(job) for job in paginate(get, url, "jobs")]
        except urllib.error.HTTPError as err:
            if err.code != 404:
                raise
            # A run deleted since it was listed: kept without jobs, so it is never timed
            print(f"run {run['id']} is gone, keeping it without jobs", file=sys.stderr)
            return []

    with ThreadPoolExecutor(threads) as pool:
        jobs = list(pool.map(fetch_jobs, runs))

    out_runs = []
    for run, run_jobs in zip(runs, jobs):
        head_repo = (run.get("head_repository") or {}).get("full_name") or ""
        # `pull_requests` can list PRs of other repositories whose head branch matches
        own = [
            p
            for p in run["pull_requests"]
            if p["base"].get("repo", {}).get("url") == f"{API}/repos/{repo}"
        ]
        pr_ref = next(iter(own), None)
        opened = [
            number
            for created, number in sorted(
                by_head.get((head_repo, run["head_branch"]), [])
            )
            if created <= run["created_at"]
        ]
        number = pr_ref["number"] if pr_ref else (opened[-1] if opened else None)
        out_runs.append(
            {
                "id": run["id"],
                "workflow": run["name"],
                "event": run["event"],
                "pr": number,
                "head_repo": head_repo,
                "head_branch": run["head_branch"],
                "head_sha": run["head_sha"],
                "base_sha": pr_ref["base"]["sha"] if pr_ref else None,
                # pull_request runs test the merge ref, whose SHA the runs API does not expose
                "tested_sha": run["head_sha"] if run["event"] == "push" else None,
                "attempts": run["run_attempt"],
                "status": run["status"],
                "conclusion": run["conclusion"],
                "created_at": run["created_at"],
                "run_started_at": run["run_started_at"],
                "url": run["html_url"],
                "jobs": run_jobs,
            }
        )

    numbers = sorted({r["pr"] for r in out_runs if r["pr"] is not None})
    print(f"classifying {len(numbers)} pull requests", file=sys.stderr)

    def fetch_files(number: int) -> List[str]:
        return [
            f["filename"]
            for f in paginate(get, f"/repos/{repo}/pulls/{number}/files?per_page=100")
        ]

    with ThreadPoolExecutor(threads) as pool:
        for number, files in zip(numbers, pool.map(fetch_files, numbers)):
            pulls.setdefault(
                str(number), {"fork": None, "draft": None, "labels": [], "url": None}
            )
            pulls[str(number)]["change_types"] = classify(files)

    protection, _ = get(f"/repos/{repo}/branches/main")
    required = (
        (protection.get("protection") or {}).get("required_status_checks") or {}
    ).get("contexts")

    def fetch_gate(sha: str) -> Optional[Dict[str, Any]]:
        # shortcut: one page of statuses, newest first; a head with over 100 statuses loses its oldest
        url = f"/repos/{repo}/commits/{sha}/statuses?per_page=100"
        try:
            statuses, _ = get(url)
        except urllib.error.HTTPError as err:
            if err.code not in (404, 422):
                raise
            print(
                f"commit {sha} is gone, keeping it without a gate status",
                file=sys.stderr,
            )
            return None
        return gate_decision(statuses)

    heads = sorted(
        {str(r["head_sha"]) for r in out_runs if r["event"] == "pull_request"}
    )
    with ThreadPoolExecutor(threads) as pool:
        gates = dict(zip(heads, pool.map(fetch_gate, heads)))
    return {
        "repo": repo,
        "since": format_time(since),
        "until": format_time(until),
        "required_checks": required,
        "runs": out_runs,
        "pulls": {n: pulls[str(n)] for n in map(str, numbers)},
        "gate": {sha: gate for sha, gate in gates.items() if gate},
    }


def percentile(values: List[float], p: float) -> Optional[float]:
    """Linear interpolation between closest ranks; p=0.5 is the median."""
    if not values:
        return None
    ordered = sorted(values)
    k = (len(ordered) - 1) * p
    low = int(k)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (k - low)


def seconds(start: str, end: str) -> float:
    return (parse_time(end) - parse_time(start)).total_seconds()


def platform(labels: List[str]) -> str:
    text = " ".join(labels).lower()
    return next((p for p in ("windows", "macos", "ubuntu") if p in text), "other")


def duration(job: Dict[str, Any]) -> float:
    if (
        job["conclusion"] == "skipped"
        or not job["started_at"]
        or not job["completed_at"]
    ):
        return 0.0
    return seconds(job["started_at"], job["completed_at"])


def attempt_one(run: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [j for j in run["jobs"] if j["attempt"] == 1]


def is_draft_ci(run: Dict[str, Any]) -> bool:
    """Every CI job skips drafts, so a finished CI run with only skipped jobs ran on a draft."""
    jobs = attempt_one(run)
    return (
        run["workflow"] == "CI"
        and run["status"] == "completed"
        and bool(jobs)
        and all(j["conclusion"] == "skipped" for j in jobs)
    )


def started(run: Dict[str, Any]) -> str:
    """When the first attempt created its first job, after any approval wait."""
    return min([j["created_at"] for j in attempt_one(run)] or [run["created_at"]])


def was_cancelled(run: Dict[str, Any]) -> bool:
    """Whether the first attempt was cancelled, whatever a rerun concluded."""
    jobs = attempt_one(run)
    if any(j["conclusion"] == "cancelled" for j in jobs):
        return True
    return not jobs and run["attempts"] == 1 and run["conclusion"] == "cancelled"


def shift(value: str, delta_s: int) -> str:
    return format_time(parse_time(value) + timedelta(seconds=delta_s))


def gate_decision(statuses: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The gate's latest status, timed from when it first reached that state.

    The gate posts again on every workflow run it follows, so a later repeat of the same verdict
    keeps the time of the first.
    """
    found = [s for s in statuses if s["context"] == GATE_CONTEXT]
    if not found:
        return None
    first = found[0]
    for status in found[1:]:
        if status["state"] == found[0]["state"]:
            first = status
        elif status["state"] != "pending":
            break
    return {
        "state": found[0]["state"],
        "description": found[0]["description"],
        "decided_at": first["created_at"],
    }


def legacy_verdict(runs: List[Dict[str, Any]], required: Set[str]) -> Optional[str]:
    """The required checks' verdict from the latest job of each; None until all have finished."""
    jobs = [j for r in runs for j in r["jobs"] if j["name"] in required]
    # A rerun of an earlier run can be newer than a later run: job creation orders them
    latest = {j["name"]: j for j in sorted(jobs, key=lambda j: j["created_at"])}
    if not required or set(latest) != required:
        return None
    if any(j["status"] != "completed" for j in latest.values()):
        return None
    return (
        "success"
        if all(j["conclusion"] in PASSING for j in latest.values())
        else "failure"
    )


def gate_verdict(gate: Optional[Dict[str, Any]]) -> Optional[str]:
    """success or failure once the gate has judged this head; None otherwise."""
    if not gate or gate["description"].startswith(("Superseded", "Draft")):
        return None
    return {"success": "success", "failure": "failure", "error": "failure"}.get(
        gate["state"]
    )


def revisions(snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Group pull_request runs by (PR, head SHA) and measure each revision."""
    groups: Dict[Tuple[Any, str], List[Dict[str, Any]]] = {}
    reporting: Dict[str, List[Dict[str, Any]]] = {}
    for run in snapshot["runs"]:
        if run["event"] == "pull_request" and run["workflow"] in REPORTING_WORKFLOWS:
            reporting.setdefault(run["head_sha"], []).append(run)
        elif run["event"] == "pull_request":
            key = (
                run["pr"] or f"{run['head_repo']}:{run['head_branch']}",
                run["head_sha"],
            )
            groups.setdefault(key, []).append(run)
    # Same-repo branches also get push runs: (branch, SHA) ties them to one revision
    push_runner_s: Dict[Tuple[str, str], float] = {}
    for run in snapshot["runs"]:
        if run["event"] == "push":
            key = (run["head_branch"], run["head_sha"])
            push_runner_s[key] = push_runner_s.get(key, 0.0) + sum(
                duration(j) for j in run["jobs"]
            )
    # Once required, the gate's own status is not a legacy check
    required = set(snapshot.get("required_checks") or []) - {GATE_CONTEXT}
    newest: Dict[Any, str] = {}
    for (pr, _), runs in groups.items():
        newest[pr] = max([newest.get(pr, "")] + [r["created_at"] for r in runs])

    result = []
    for (pr, sha), runs in sorted(
        groups.items(), key=lambda item: min(r["created_at"] for r in item[1])
    ):
        runs.sort(key=lambda r: r["created_at"])
        # Runs up to the last draft CI run belong to the draft
        drafts = [r["created_at"] for r in runs if is_draft_ci(r)]
        cutoff = shift(max(drafts), MATCHED_LAUNCH_WINDOW_S) if drafts else ""
        # The first run of each workflow is the feedback the push got. A label change cancels
        # the first Changelog check run: the run that replaced it gave the feedback.
        first_runs: Dict[str, Dict[str, Any]] = {}
        for run in runs:
            current = first_runs.get(run["workflow"])
            if run["created_at"] > cutoff and (
                current is None or (was_cancelled(current) and not was_cancelled(run))
            ):
                first_runs[run["workflow"]] = run
        if not first_runs:
            first_runs = {r["workflow"]: r for r in reversed(runs)}
        t0 = min(started(r) for r in first_runs.values())
        jobs = [(r, j) for r in first_runs.values() for j in attempt_one(r)]
        ran = [j for _, j in jobs if j["conclusion"] != "skipped"]
        all_jobs = [j for r in runs for j in r["jobs"]]
        pull = snapshot["pulls"].get(str(pr), {})
        ci = first_runs.get("CI")
        cancelled = any(was_cancelled(r) for r in first_runs.values())

        gate = (snapshot.get("gate") or {}).get(sha)
        rev: Dict[str, Any] = {
            "pr": pr,
            "head_sha": sha,
            "started_at": t0,
            "gate": gate,
            "gate_verdict": gate_verdict(gate),
            "legacy_verdict": legacy_verdict(runs + reporting.get(sha, []), required),
            "fork": pull.get("fork"),
            "change_types": pull.get("change_types") or ["unknown"],
            "workflows": sorted(first_runs),
            "url": (ci or runs[0])["url"],
            "ready": bool(ci and ci["created_at"] > cutoff),
            # Cancelled feedback is not a measurement: it is counted, never timed.
            "complete": bool(ran)
            and not cancelled
            and all(r["status"] == "completed" for r in first_runs.values())
            and all(j["status"] == "completed" for _, j in jobs),
            "cancelled": cancelled,
            "superseded": cancelled and newest[pr] > max(r["created_at"] for r in runs),
            "reruns": sum(r["attempts"] > 1 for r in runs),
            "repeats": len(runs) - len(first_runs),
            "launch_spread_s": seconds(
                min(r["created_at"] for r in first_runs.values()),
                max(r["created_at"] for r in first_runs.values()),
            ),
            # Fork runs from first-time contributors wait for a maintainer before any job is created
            "approval_wait_s": max(
                seconds(r["created_at"], started(r)) for r in first_runs.values()
            ),
            "jobs_success_or_failure": sum(
                j["conclusion"] in ("success", "failure") for _, j in jobs
            ),
            "queue_s": sum(
                seconds(j["created_at"], j["started_at"])
                for j in ran
                if j["started_at"]
            ),
            # Jobs are created once their `needs` succeed, so this is the wait on other jobs.
            "dependency_s": sum(
                seconds(started(r), j["created_at"])
                for r, j in jobs
                if j["conclusion"] != "skipped"
            ),
            "execution_s": sum(duration(j) for j in ran),
            "all_attempts_execution_s": sum(duration(j) for j in all_jobs),
            # Every attempt and repeat on this SHA, plus the push runs a same-repo branch also gets
            "total_runner_s": sum(duration(j) for j in all_jobs)
            + push_runner_s.get((runs[0]["head_branch"], sha), 0.0),
            "cancelled_execution_s": sum(
                duration(j) for j in all_jobs if j["conclusion"] == "cancelled"
            ),
            "last_job_s": None,
            "required_s": None,
            "gate_s": None,
            "first_failure_s": None,
            "platform_last_job_s": {},
        }
        # Jobs still running or cancelled would have finished later, so the earliest finished
        # failure is the first failure even on a cancelled or superseded revision.
        failures = [
            seconds(t0, j["completed_at"])
            for j in ran
            if j["conclusion"] in FAILURES and j["completed_at"]
        ]
        rev["first_failure_s"] = min(failures) if failures else None
        if rev["complete"]:
            rev["last_job_s"] = max(seconds(t0, j["completed_at"]) for j in ran)
            names = {j["name"] for _, j in jobs} | {
                j["name"] for r in reporting.get(sha, []) for j in attempt_one(r)
            }
            # A required check that never reported blocks the merge: no number, never a faster one.
            if required and required <= names:
                # None when every required job was skipped
                rev["required_s"] = max(
                    (
                        seconds(t0, j["completed_at"])
                        for j in ran
                        if j["name"] in required
                    ),
                    default=None,
                )
            if gate and rev["gate_verdict"]:
                rev["gate_s"] = seconds(t0, gate["decided_at"])
            for job in ran:
                key = platform(job["labels"])
                end = seconds(t0, job["completed_at"])
                rev["platform_last_job_s"][key] = max(
                    rev["platform_last_job_s"].get(key, 0.0), end
                )
        result.append(rev)
    return result


def summarize(values: List[Optional[float]], min_sample: int = 1) -> str:
    kept = [v for v in values if v is not None]
    if not kept:
        return "n=0    p50=     - p90=     -"
    if len(kept) < min_sample:
        return f"n={len(kept):<4} insufficient data"
    return f"n={len(kept):<4} p50={percentile(kept, 0.5):6.0f} p90={percentile(kept, 0.9):6.0f}"


def matched_sample(revs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [
        r
        for r in revs
        if r["complete"]
        and r["workflows"] == sorted(WORKFLOWS)
        and r["launch_spread_s"] <= MATCHED_LAUNCH_WINDOW_S
        and not r["reruns"]
        and not r["repeats"]
    ]


def median(values: List[Optional[float]]) -> str:
    kept = [v for v in values if v is not None]
    return f"{statistics.median(kept):.0f}s" if kept else "-"


def first_attempt_conclusion(run: Dict[str, Any]) -> Optional[str]:
    """Conclusion of the first attempt, None while it runs; the run's own reflects the last attempt."""
    jobs = attempt_one(run)
    # A run that failed to start has no jobs: no feedback to time, never a 0s one
    if not jobs:
        return None
    if run["attempts"] == 1:
        if run["status"] != "completed":
            return None
        return "failure" if run["conclusion"] in FAILURES else run["conclusion"]
    if any(j["status"] != "completed" for j in jobs):
        return None
    if any(j["conclusion"] == "cancelled" for j in jobs):
        return "cancelled"
    return "failure" if any(j["conclusion"] in FAILURES for j in jobs) else "success"


def ci_workflow_runs(snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Pull request CI runs whose first attempt ended in success or failure.

    A CI run is matched when other workflows ran on the same head, created within 30s of it,
    and none of them was rerun, cancelled or unfinished.
    """
    by_head: Dict[str, List[Dict[str, Any]]] = {}
    for run in snapshot["runs"]:
        if (
            run["event"] == "pull_request"
            and run["workflow"] not in REPORTING_WORKFLOWS
        ):
            by_head.setdefault(run["head_sha"], []).append(run)

    def end(run: Dict[str, Any]) -> str:
        done = [j["completed_at"] for j in attempt_one(run) if j["completed_at"]]
        return max(done or [run["created_at"]])

    result = []
    for ci in snapshot["runs"]:
        if (
            ci["workflow"] != "CI"
            or ci["event"] != "pull_request"
            or is_draft_ci(ci)
            or first_attempt_conclusion(ci) not in ("success", "failure")
        ):
            continue
        companions = [
            r
            for r in by_head[ci["head_sha"]]
            if r["workflow"] != "CI"
            and abs(seconds(ci["created_at"], r["created_at"]))
            <= MATCHED_LAUNCH_WINDOW_S
        ]
        matched = bool(companions) and all(
            r["attempts"] == 1
            and first_attempt_conclusion(r) not in (None, "cancelled")
            for r in companions
        )
        group = [ci] + companions
        result.append(
            {
                "id": ci["id"],
                "created_at": ci["created_at"],
                "elapsed_s": seconds(ci["created_at"], end(ci)),
                "runner_s": sum(duration(j) for j in attempt_one(ci)),
                "matched_elapsed_s": (
                    seconds(
                        min(r["created_at"] for r in group), max(end(r) for r in group)
                    )
                    if matched
                    else None
                ),
            }
        )
    return result


def minutes(value: Optional[float]) -> str:
    if value is None:
        return "-"
    rounded = int(value + 0.5)
    return f"{rounded // 60}m{rounded % 60:02d}s"


def ci_table(snapshot: Dict[str, Any], periods: List[Tuple[str, str]]) -> List[str]:
    runs = ci_workflow_runs(snapshot)
    out = [
        "",
        "Pull request CI first attempts (success or failure), medians",
        f"  {'period':<24}{'CI elapsed':>16}{'matched elapsed':>21}{'CI runner-minutes':>23}",
    ]
    for start, end in periods:
        group = [r for r in runs if start <= r["created_at"] < end]
        matched = [
            r["matched_elapsed_s"] for r in group if r["matched_elapsed_s"] is not None
        ]
        ci_n = f"(n={len(group)})"
        out.append(
            f"  {start[:10] + '..' + end[:10]:<24}"
            f"{minutes(statistics.median([r['elapsed_s'] for r in group]) if group else None):>8} {ci_n:<7}"
            f"{minutes(statistics.median(matched) if matched else None):>12} {'(n=' + str(len(matched)) + ')':<8}"
            f"{minutes(statistics.median([r['runner_s'] for r in group]) if group else None):>14} {ci_n:<8}"
        )
    return out


def report(
    snapshot: Dict[str, Any],
    periods: Optional[List[Tuple[str, str]]] = None,
    min_sample: int = 1,
    plan_changes: Sequence[str] = (),
) -> str:
    """plan_changes: when each change to the planner landed on main."""
    revs = revisions(snapshot)
    ready = [r for r in revs if r["ready"]]
    timed = [r for r in ready if r["complete"]]

    def stats(values: List[Optional[float]]) -> str:
        return summarize(values, min_sample)

    def row(label: str, key: str, group: List[Dict[str, Any]] = timed) -> str:
        return f"  {label:<24}{stats([r[key] for r in group])}"

    out = [
        f"{snapshot['repo']}  {snapshot['since']} .. {snapshot['until']}",
        f"PR revisions {len(revs)}  ready {len(ready)}  timed {len(timed)}  "
        f"cancelled {sum(r['cancelled'] for r in ready)} (superseded {sum(r['superseded'] for r in ready)})  "
        f"incomplete {sum(not r['complete'] and not r['cancelled'] for r in ready)}",
        f"reruns {sum(r['reruns'] for r in revs)}  repeats (label, reopen, draft) {sum(r['repeats'] for r in revs)}",
        "",
        "All ready PR revisions, seconds from the first job created",
        row("last applicable job", "last_job_s"),
        row("required checks", "required_s"),
        row(f"gate ({GATE_CONTEXT})", "gate_s"),
        row("first failure", "first_failure_s", ready)
        + f"  {sum(not r['complete'] and r['first_failure_s'] is None for r in ready)}"
        " unfinished without a failure left out",
        row("queue, summed", "queue_s"),
        row("dependency, summed", "dependency_s"),
        row("execution, summed", "execution_s"),
        f"  {'approval wait > 60s':<24}"
        + stats([r["approval_wait_s"] for r in timed if r["approval_wait_s"] > 60]),
        f"  {'runner-minutes, summed':<24}"
        + stats([r["total_runner_s"] / 60 for r in timed])
        + "  per revision, all workflows and attempts",
        f"  runner-minutes          {sum(r['all_attempts_execution_s'] for r in revs) / 60:.0f} all attempts, "
        f"{sum(r['cancelled_execution_s'] for r in revs) / 60:.0f} cancelled",
        "",
        "Last applicable job by change type",
    ]
    for kind in sorted({k for r in timed for k in r["change_types"]}):
        out.append(
            row(kind, "last_job_s", [r for r in timed if kind in r["change_types"]])
        )
    out.append("Last applicable job by origin")
    for label, fork in (("same repo", False), ("fork", True), ("unknown", None)):
        group = [r for r in timed if r["fork"] is fork]
        if group:
            out.append(row(label, "last_job_s", group))
    out.append("Last job on each platform")
    for name in sorted({p for r in timed for p in r["platform_last_job_s"]}):
        out.append(
            f"  {name:<24}{stats([r['platform_last_job_s'].get(name) for r in timed])}"
        )

    matched = matched_sample(revs)
    left_out = [
        r
        for r in revs
        if r not in matched
        and r["workflows"] == sorted(WORKFLOWS)
        and r["launch_spread_s"] <= MATCHED_LAUNCH_WINDOW_S
        and not r["reruns"]
    ]
    last_jobs = [r["last_job_s"] for r in matched]
    out += [
        "",
        f"Six-workflow sample: all six launched within {MATCHED_LAUNCH_WINDOW_S}s, no reruns",
        f"  revisions {len(matched)}  jobs (success or failure) {sum(r['jobs_success_or_failure'] for r in matched)}",
        f"  left out: {sum(r['cancelled'] for r in left_out)} cancelled, "
        f"{sum(not r['complete'] and not r['cancelled'] for r in left_out)} still running, "
        f"{sum(r['complete'] and r['repeats'] > 0 for r in left_out)} with label/reopen repeats",
        f"  median last job         {median(last_jobs)}  (10x goal {median([v / 10 for v in last_jobs])})",
        f"  median required checks  {median([r['required_s'] for r in matched])}",
        f"  median execution        {median([r['execution_s'] for r in matched])}",
        f"  median runner-minutes   {minutes_median([r['total_runner_s'] for r in matched])}"
        f"  (60% target {minutes_median([r['total_runner_s'] * 0.4 for r in matched])})",
    ]
    out += shadow(ready, stats, plan_changes)
    out += ci_table(snapshot, periods or [(snapshot["since"], snapshot["until"])])
    return "\n".join(out)


def shadow(
    ready: List[Dict[str, Any]],
    stats: Callable[[List[Optional[float]]], str] = summarize,
    plan_changes: Sequence[str] = (),
) -> List[str]:
    """The gate against the legacy required checks, on the ready revisions both judged."""
    judged = [r for r in ready if r["gate"]]
    # The gate does not judge a superseded head or a draft
    passed_over = [
        r
        for r in judged
        if r["gate"]["description"].startswith(("Superseded", "Draft"))
    ]
    paired = [r for r in judged if r["gate_verdict"] and r["legacy_verdict"]]
    pairs = Counter((r["gate_verdict"], r["legacy_verdict"]) for r in paired)
    false_green = [
        r for r in paired if r["gate_verdict"] == "success" != r["legacy_verdict"]
    ]
    blocks = [
        r for r in paired if r["legacy_verdict"] == "success" != r["gate_verdict"]
    ]
    # The gate plans with the planner on main when it runs: a run older than a planner change
    # it is judged under can lack a check the new plan expects
    skewed = [
        r
        for r in blocks
        if any(r["started_at"] < t <= r["gate"]["decided_at"] for t in plan_changes)
    ]
    findings: Counter = Counter()
    for r in blocks:
        text = r["gate"]["description"]
        # "2 failed: ci/lint, perfbench/benchmark" names each failed check
        findings.update(
            text.split(": ", 1)[1].split(", ") if " failed: " in text else [text]
        )
    days = {r["started_at"][:10] for r in paired}
    working = {d for d in days if datetime.strptime(d, "%Y-%m-%d").weekday() < 5}
    types = Counter(k for r in paired for k in r["change_types"])
    # A disagreement stops the gate at its first failure: only agreeing greens time it fairly
    both = [
        r
        for r in paired
        if r["gate_verdict"] == r["legacy_verdict"] == "success"
        and r["required_s"] is not None
        and r["gate_s"] is not None
    ]
    out = [
        "",
        f"Shadow gate ({GATE_CONTEXT}) against the legacy required checks, ready revisions",
        f"  paired {len(paired)} (target 30)  working days {len(working)} (target 5)  "
        f"no gate status {len(ready) - len(judged)}  superseded or draft {len(passed_over)}  "
        f"unfinished {len(judged) - len(paired) - len(passed_over)}",
        f"  both green {pairs[('success', 'success')]}  both red {pairs[('failure', 'failure')]}  "
        f"gate green, legacy red {len(false_green)} (target 0)  gate red, legacy green {len(blocks)}"
        f" (plan changed under the run {len(skewed)})",
        "  change types: "
        + (", ".join(f"{k} {n}" for k, n in sorted(types.items())) or "none"),
        f"  Both green, {len(both)} timed, seconds from the first job created",
        f"  {'required checks':<24}{stats([r['required_s'] for r in both])}",
        f"  {'gate verdict':<24}{stats([r['gate_s'] for r in both])}",
    ]
    if findings:
        out.append(
            "  gate red, legacy green, by gate finding: "
            + ", ".join(f"{k} {n}" for k, n in findings.most_common())
        )
    for label, group in (
        ("GATE GREEN, LEGACY RED", false_green),
        ("gate red, legacy green", blocks),
    ):
        out += [
            f"  {label}: PR #{r['pr']} {r['head_sha'][:9]}"
            + (" (plan changed under the run)" if r in skewed else "")
            + f" {r['gate']['description']}  {r['url']}"
            for r in group
        ]
    return out


def minutes_median(values: List[float]) -> str:
    return minutes(statistics.median(values) if values else None)


def parse_period(value: str) -> Tuple[str, str]:
    start, end = value.split("..")
    return format_time(parse_bound(start)), format_time(parse_bound(end))


def merge(snapshots: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One snapshot from several, such as daily ones; a later snapshot wins for the same run."""
    runs = {run["id"]: run for snap in snapshots for run in snap["runs"]}
    return {
        "repo": snapshots[-1]["repo"],
        "since": min(snap["since"] for snap in snapshots),
        "until": max(snap["until"] for snap in snapshots),
        "required_checks": snapshots[-1]["required_checks"],
        "runs": sorted(runs.values(), key=lambda r: r["created_at"]),
        "pulls": {n: p for snap in snapshots for n, p in snap["pulls"].items()},
        "gate": {
            sha: g for snap in snapshots for sha, g in (snap.get("gate") or {}).items()
        },
    }


def plan_changes(git_dir: str, ref: str = "origin/main") -> List[str]:
    """When each change to the planner landed on ref: merge commits carry the merge time."""
    out = subprocess.run(
        [
            "git",
            "-C",
            git_dir,
            "log",
            "--first-parent",
            "--format=%cI",
            ref,
            "--",
            PLANNER,
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [
        format_time(datetime.fromisoformat(line).astimezone(timezone.utc))
        for line in out.split()
    ]


def snapshot_runs(get: Transport, repo: str, names: List[str]) -> Dict[str, int]:
    """The newest run of the monitor on main that holds each named snapshot artifact.

    Only scheduled or dispatched runs of the monitor's own file count: a fork pull request can run
    a changed workflow that uploads an artifact of any name.
    """
    url = (
        f"/repos/{repo}/actions/workflows/ci-monitor.yml/runs?branch=main&per_page=100"
    )
    runs, _ = get(url)
    found: Dict[str, int] = {}
    for run in runs["workflow_runs"]:
        trusted = (
            run["event"] in ("schedule", "workflow_dispatch")
            and run["path"] == MONITOR
            and run["head_branch"] == "main"
            and (run.get("head_repository") or {}).get("full_name") == repo
        )
        if not trusted or len(found) == len(names):
            continue
        artifacts, _ = get(f"/repos/{repo}/actions/runs/{run['id']}/artifacts")
        for artifact in artifacts["artifacts"]:
            if artifact["name"] in names and not artifact["expired"]:
                found.setdefault(artifact["name"], run["id"])
    return found


def regressions(
    current: List[Dict[str, Any]],
    baseline: List[Dict[str, Any]],
    min_sample: int,
    against: str,
) -> List[str]:
    """Groups whose p90 feedback time or median runner-minutes rose above the threshold."""

    def measures(revs: List[Dict[str, Any]]) -> Dict[str, List[float]]:
        out: Dict[str, List[float]] = {}
        for r in revs:
            if not (r["ready"] and r["complete"]):
                continue
            for kind in ["all"] + [f"change type {k}" for k in r["change_types"]]:
                out.setdefault(f"feedback p90, {kind}", []).append(r["last_job_s"])
                out.setdefault(f"runner-minutes median, {kind}", []).append(
                    r["total_runner_s"] / 60
                )
            for os_name, end in r["platform_last_job_s"].items():
                out.setdefault(f"feedback p90, OS {os_name}", []).append(end)
        return out

    now, before = measures(current), measures(baseline)
    lines, small = [], 0
    for name in sorted(set(now) | set(before)):
        if min(len(now.get(name, [])), len(before.get(name, []))) < min_sample:
            small += 1
            continue
        p = 0.9 if name.startswith("feedback p90") else 0.5
        value = percentile(now[name], p) or 0.0
        base = percentile(before[name], p) or 0.0
        if base and value > base * (1 + REGRESSION):
            lines.append(
                f"  {name}: {value:.0f} against {base:.0f} (+{value / base - 1:.0%})"
            )
    header = (
        f"Regressions against {against}: more than {REGRESSION:.0%},"
        f" at least {min_sample} revisions in each ({small} groups with insufficient data)"
    )
    return [header] + (lines or ["  none"])


def false_greens(snapshot: Dict[str, Any], since: str) -> int:
    """Revisions started since `since` where the gate is green and the legacy checks block."""
    return sum(
        r["ready"]
        and r["started_at"] >= since
        and r["gate_verdict"] == "success"
        and r["legacy_verdict"] == "failure"
        for r in revisions(snapshot)
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    col = sub.add_parser(
        "collect", help="read runs from the GitHub API into a snapshot"
    )
    col.add_argument("--repo", default="GitGuardian/ggshield")
    col.add_argument(
        "--since", required=True, help="YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ, inclusive"
    )
    col.add_argument(
        "--until", required=True, help="YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ, exclusive"
    )
    col.add_argument("--output", required=True)
    col.add_argument(
        "--keep-remaining",
        type=int,
        default=0,
        help="wait for the next rate limit window rather than go below this many calls",
    )
    snaps = sub.add_parser(
        "snapshots",
        help="print the monitor run holding each snapshot artifact, or - when none does",
    )
    snaps.add_argument("--repo", default="GitGuardian/ggshield")
    snaps.add_argument("name", nargs="+", help="artifact names")
    rep = sub.add_parser("report", help="print baseline numbers from snapshots")
    rep.add_argument("snapshot", nargs="+", help="one or more snapshots, merged")
    rep.add_argument(
        "--min-sample",
        type=int,
        default=1,
        help="print insufficient data instead of p50/p90 below this many values",
    )
    rep.add_argument(
        "--git-dir",
        help="a clone with origin/main, to count gate reds caused by a planner change",
    )
    rep.add_argument(
        "--fail-on-false-green",
        metavar="SINCE",
        type=lambda value: format_time(parse_bound(value)),
        help="exit 1 when the gate is green on a revision the legacy checks block, "
        "among revisions started since this date",
    )
    rep.add_argument("--json", help="also write per-revision metrics to this file")
    reg = sub.add_parser(
        "regressions",
        help="compare revisions started between --since and --until with those of the "
        "window before, exit 1 on a regression",
    )
    reg.add_argument(
        "snapshot", nargs="*", help="snapshots covering both windows, merged"
    )
    for flag, what in (
        ("--reference-since", "start of the pooled reference, which ends at --since"),
        ("--baseline-since", "start of the baseline window"),
        ("--since", "end of the baseline window and start of the current one"),
        ("--until", "end of the current window"),
    ):
        reg.add_argument(
            flag,
            required=True,
            type=lambda value: format_time(parse_bound(value)),
            help=f"{what}, YYYY-MM-DD",
        )
    reg.add_argument("--min-sample", type=int, default=10)
    rep.add_argument(
        "--period",
        action="append",
        type=parse_period,
        help="START..END dates (END exclusive) for the CI workflow table, repeatable",
    )
    args = parser.parse_args(argv)

    if args.command == "collect":
        snapshot = collect(
            github_transport(args.keep_remaining),
            args.repo,
            parse_bound(args.since),
            parse_bound(args.until),
        )
        with open(args.output + ".tmp", "w") as fp:
            json.dump(snapshot, fp, indent=1)
        os.replace(args.output + ".tmp", args.output)
        print(f"wrote {len(snapshot['runs'])} runs to {args.output}", file=sys.stderr)
        return 0

    if args.command == "snapshots":
        found = snapshot_runs(github_transport(), args.repo, args.name)
        for name in args.name:
            print(found.get(name, "-"), name)
        return 0

    snapshots = []
    for path in args.snapshot:
        with open(path) as fp:
            snapshots.append(json.load(fp))
    if not snapshots:
        # A failed collection fails its own step; this one only says there is nothing to compare
        print("Regressions: insufficient data, no snapshot")
        return 0
    snapshot = merge(snapshots)
    snapshot["required_checks"] = list(LEGACY_CHECKS)
    if args.command == "regressions":
        # Whole revisions, built before the cut: a revision's runs can span the boundary.
        revs = revisions(snapshot)
        current = [r for r in revs if args.since <= r["started_at"] < args.until]
        baseline = [
            r for r in revs if args.baseline_since <= r["started_at"] < args.since
        ]
        # One pooled reference: a minimum over many windows is biased low by noise.
        reference = [
            r for r in revs if args.reference_since <= r["started_at"] < args.since
        ]
        days = (parse_bound(args.since) - parse_bound(args.reference_since)).days
        minimum = max(args.min_sample, 1)
        found = [
            regressions(current, baseline, minimum, "the 7 days before"),
            regressions(current, reference, minimum, f"the {days} days before"),
        ]
        print("\n\n".join("\n".join(lines) for lines in found))
        return 1 if any(lines[1:] != ["  none"] for lines in found) else 0
    changes = plan_changes(args.git_dir) if args.git_dir else []
    print(report(snapshot, args.period, args.min_sample, changes))
    if args.json:
        with open(args.json, "w") as fp:
            json.dump(revisions(snapshot), fp, indent=1)
    since = args.fail_on_false_green
    return 1 if since and false_greens(snapshot, since) else 0


if __name__ == "__main__":
    sys.exit(main())
