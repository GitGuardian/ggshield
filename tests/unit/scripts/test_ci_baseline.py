import json
import os
import random
import subprocess
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import ci_baseline
import pytest


# Trimmed GitHub API pages for PR #1780 at 25160508, whose CI run failed on the AI hook equivalence job
API_PAGES = Path(__file__).parent / "ci_baseline_fixtures" / "api_pages.json"
BASE = datetime(2026, 12, 17, 13, 0, tzinfo=timezone.utc)


def replay(pages: Dict[str, Any]):
    calls: List[str] = []

    def get(url: str) -> Tuple[Any, Optional[str]]:
        calls.append(url)
        page = pages[url]
        return page["data"], page["next"]

    return get, calls


def at(offset: Optional[int]) -> Optional[str]:
    return (
        None
        if offset is None
        else ci_baseline.format_time(BASE + timedelta(seconds=offset))
    )


def job(
    name,
    created,
    started,
    completed,
    conclusion="success",
    attempt=1,
    labels=("ubuntu-22.04",),
):
    return {
        "name": name,
        "attempt": attempt,
        "status": "completed" if completed is not None else "in_progress",
        "conclusion": conclusion if completed is not None else None,
        "created_at": at(created),
        "started_at": at(started),
        "completed_at": at(completed),
        "labels": list(labels),
    }


def run(
    workflow,
    sha,
    created,
    jobs,
    pr=1,
    conclusion="success",
    attempts=1,
    status="completed",
):
    return {
        "id": f"{workflow}/{sha}/{created}",
        "workflow": workflow,
        "event": "pull_request",
        "pr": pr,
        "head_repo": "GitGuardian/ggshield",
        "head_branch": "topic",
        "head_sha": sha,
        "attempts": attempts,
        "status": status,
        "conclusion": conclusion,
        "created_at": at(created),
        "url": f"https://example.test/{workflow}/{sha}",
        "jobs": jobs,
    }


def six_workflows(sha: str, start: int = 0, ci_jobs=None) -> List[Dict[str, Any]]:
    runs = [
        run(w, sha, start, [job(w, start, start + 10, start + 70)])
        for w in ci_baseline.WORKFLOWS
        if w != "CI"
    ]
    ci_jobs = ci_jobs or [job("Lint package", start, start + 5, start + 100)]
    return [run("CI", sha, start, ci_jobs)] + runs


def snapshot(runs, required=("Lint package",), pulls=None) -> Dict[str, Any]:
    return {
        "repo": "GitGuardian/ggshield",
        "since": at(0),
        "until": at(86400),
        "required_checks": list(required),
        "runs": runs,
        "pulls": pulls or {"1": {"fork": False, "change_types": ["python"]}},
    }


def api_status(state, description="All 9 planned checks passed", offset=200):
    return {
        "context": "CI passed",
        "state": state,
        "description": description,
        "created_at": at(offset),
    }


def gate_status(state, description="All 9 planned checks passed", offset=200):
    return {"state": state, "description": description, "decided_at": at(offset)}


def by_sha(snap: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {r["head_sha"]: r for r in ci_baseline.revisions(snap)}


def test_collect_from_recorded_api_pages():
    """
    GIVEN recorded API pages for one PR revision that ran all six workflows
    WHEN collecting and reporting the window
    THEN every run, job and PR detail comes through, and the timings match the recorded jobs
    """
    get, calls = replay(json.loads(API_PAGES.read_text()))

    snap = ci_baseline.collect(
        get,
        "GitGuardian/ggshield",
        ci_baseline.parse_bound("2026-12-17T13:19:00Z"),
        ci_baseline.parse_bound("2026-12-17T13:21:00Z"),
        threads=1,
    )

    assert sorted(r["workflow"] for r in snap["runs"]) == sorted(ci_baseline.WORKFLOWS)
    # The runs listing drops `pull_requests` once the PR head moves on: the PR comes from its head branch
    assert {
        (r["pr"], r["head_sha"][:8], r["base_sha"], r["tested_sha"])
        for r in snap["runs"]
    } == {(1780, "25160508", None, None)}
    ci = next(r for r in snap["runs"] if r["workflow"] == "CI")
    assert len(ci["jobs"]) == 14
    assert {"Lint package", "check-changelog"} <= set(snap["required_checks"])
    assert snap["pulls"] == {
        "1780": {
            "fork": False,
            "draft": False,
            "labels": ["skip-changelog", "rust"],
            "url": "https://github.com/GitGuardian/ggshield/pull/1780",
            "change_types": ["dependencies", "rust", "tests"],
        }
    }
    # Nothing but the read endpoints the collector needs
    assert all("/logs" not in url for url in calls)

    (rev,) = ci_baseline.revisions(snap)
    assert rev["complete"] and not rev["cancelled"]
    assert (rev["first_failure_s"], rev["required_s"], rev["last_job_s"]) == (
        1136,
        677,
        1644,
    )
    assert ci_baseline.matched_sample([rev]) == [rev]
    assert "revisions 1  jobs (success or failure)" in ci_baseline.report(snap)


def test_list_runs_queries_one_day_at_a_time_and_follows_pages():
    """
    GIVEN a two-day window whose first day spans two pages
    WHEN listing runs
    THEN each day is queried separately and every page is read
    """
    day1 = "/repos/o/r/actions/runs?per_page=100&created=2026-12-16T00:00:00Z..2026-12-16T23:59:59Z"
    day2 = "/repos/o/r/actions/runs?per_page=100&created=2026-12-17T00:00:00Z..2026-12-17T23:59:59Z"
    get, calls = replay(
        {
            day1: {
                "data": {"total_count": 3, "workflow_runs": [{"id": 1}, {"id": 2}]},
                "next": "page2",
            },
            "page2": {
                "data": {"total_count": 3, "workflow_runs": [{"id": 3}]},
                "next": None,
            },
            day2: {
                "data": {"total_count": 1, "workflow_runs": [{"id": 4}]},
                "next": None,
            },
        }
    )

    runs = ci_baseline.list_runs(
        get,
        "o/r",
        ci_baseline.parse_bound("2026-12-16"),
        ci_baseline.parse_bound("2026-12-18"),
    )

    assert [r["id"] for r in runs] == [1, 2, 3, 4]
    assert calls == [day1, "page2", day2]


def test_list_runs_splits_a_window_over_the_search_cap():
    """
    GIVEN a day with more runs than one query returns, whose first half is still over the cap
    WHEN listing runs
    THEN the window is halved until each query is under the cap, and each run is kept once
    """

    def url(start: str, end: str) -> str:
        return f"/repos/o/r/actions/runs?per_page=100&created=2026-12-22T{start}Z..2026-12-22T{end}Z"

    def page(
        total: int, ids: List[int], next_url: Optional[str] = None
    ) -> Dict[str, Any]:
        runs = [{"id": i} for i in ids]
        return {"data": {"total_count": total, "workflow_runs": runs}, "next": next_url}

    day = url("00:00:00", "23:59:59")
    am = url("00:00:00", "11:59:59")
    early, late = url("00:00:00", "05:59:59"), url("06:00:00", "11:59:59")
    pm = url("12:00:00", "23:59:59")
    get, calls = replay(
        {
            day: page(1116, [9]),
            am: page(1001, [9]),
            early: page(3, [1, 2], "page2"),
            # A run created meanwhile shifts the listing: run 2 comes again
            "page2": page(3, [2, 3]),
            late: page(1, [4]),
            pm: page(1, [5]),
        }
    )

    runs = ci_baseline.list_runs(
        get,
        "o/r",
        ci_baseline.parse_bound("2026-12-22"),
        ci_baseline.parse_bound("2026-12-23"),
    )

    assert [r["id"] for r in runs] == [1, 2, 3, 4, 5]
    assert calls == [day, am, early, "page2", late, pm]


def test_list_runs_fails_closed_when_one_second_is_over_the_search_cap():
    """
    GIVEN a window that cannot be split and has as many runs as the API returns for one query
    WHEN listing runs
    THEN the collector stops instead of silently dropping runs
    """
    url = "/repos/o/r/actions/runs?per_page=100&created=2026-12-16T00:00:00Z..2026-12-16T00:00:00Z"
    get, _ = replay(
        {url: {"data": {"total_count": 1000, "workflow_runs": []}, "next": None}}
    )

    with pytest.raises(SystemExit, match="over the API cap"):
        ci_baseline.list_runs(
            get,
            "o/r",
            ci_baseline.parse_bound("2026-12-16T00:00:00Z"),
            ci_baseline.parse_bound("2026-12-16T00:00:01Z"),
        )


def test_revision_splits_queue_dependency_and_execution():
    """
    GIVEN a CI run whose second job waits for the first, then for a runner
    WHEN measuring the revision
    THEN dependency, queue, execution, first failure and required time are kept apart
    """
    ci_jobs = [
        job("Lint package", 0, 30, 130),
        job(
            "Build and Test (macos-26, 3.9)",
            130,
            400,
            1000,
            "failure",
            labels=("macos-26",),
        ),
        job("Push Docker image", 1000, None, 1000, "skipped"),
    ]
    (rev,) = ci_baseline.revisions(
        snapshot(
            [run("CI", "a", 0, ci_jobs)], required=("Lint package", "Push Docker image")
        )
    )

    assert rev["dependency_s"] == 130
    assert rev["queue_s"] == 30 + 270
    assert rev["execution_s"] == 100 + 600
    assert rev["first_failure_s"] == 1000
    assert rev["last_job_s"] == 1000
    # The skipped required job counts as reported but adds no time
    assert rev["required_s"] == 130
    assert rev["platform_last_job_s"] == {"ubuntu": 130, "macos": 1000}


def test_a_required_check_from_a_reporting_workflow_counts_as_reported():
    """
    GIVEN a required check that only the Docker unstable workflow reports, skipped
    WHEN measuring the revision
    THEN it counts as reported, without adding a workflow, a repeat or time
    """
    runs = six_workflows("a") + [
        run(
            "Docker unstable", "a", 0, [job("Push Docker image", 0, None, 0, "skipped")]
        )
    ]
    (rev,) = ci_baseline.revisions(
        snapshot(runs, required=("Lint package", "Push Docker image"))
    )

    assert rev["workflows"] == sorted(ci_baseline.WORKFLOWS)
    assert rev["repeats"] == 0
    assert rev["required_s"] == 100
    assert rev["legacy_verdict"] == "success"
    assert ci_baseline.matched_sample([rev]) == [rev]


def test_a_reporting_workflow_as_the_only_legacy_required_check_has_no_time():
    """
    GIVEN the gate and the skipped Docker unstable job as the only required checks
    WHEN measuring the revision
    THEN it is measured without a required checks time, instead of failing
    """
    runs = six_workflows("a") + [
        run(
            "Docker unstable", "a", 0, [job("Push Docker image", 0, None, 0, "skipped")]
        )
    ]
    (rev,) = ci_baseline.revisions(
        snapshot(runs, required=("Push Docker image", ci_baseline.GATE_CONTEXT))
    )

    assert rev["complete"]
    assert rev["required_s"] is None
    assert rev["legacy_verdict"] == "success"


def test_missing_results_are_never_counted_as_faster():
    """
    GIVEN a revision missing a required check and another still running
    WHEN measuring them
    THEN the first has no required time and the second has no time at all
    """
    snap = snapshot(
        [
            run("CI", "missing", 0, [job("Lint package", 0, 5, 50)]),
            run("CI", "running", 0, [job("Lint package", 0, 5, None)]),
        ],
        required=("Lint package", "check-changelog"),
    )
    revs = by_sha(snap)

    assert revs["missing"]["last_job_s"] == 50 and revs["missing"]["required_s"] is None
    assert not revs["running"]["complete"] and revs["running"]["last_job_s"] is None
    assert "incomplete 1" in ci_baseline.report(snap)


def test_superseded_revision_keeps_its_first_failure():
    """
    GIVEN a revision whose CI and Rust failed before a new push cancelled its wheels run
    WHEN measuring it
    THEN it is superseded and untimed, yet keeps its first failure
    """
    snap = snapshot(
        [
            run(
                "CI",
                "a",
                0,
                [
                    job("Build and Test (ubuntu-22.04, 3.13)", 1, 30, 1149, "failure"),
                    job("Build and Test (macos-26, 3.13)", 1, 40, 1479, "failure"),
                    job("Lint package", 1, 20, 200),
                ],
                conclusion="failure",
            ),
            run("Rust", "a", 0, [job("Rust lint", 1, 10, 1300, "failure")]),
            run(
                "wheels",
                "a",
                0,
                [job("Build wheel", 1, 10, 1965, "cancelled")],
                conclusion="cancelled",
            ),
            run("CI", "b", 1965, [job("Lint package", 1965, 1970, 2100)]),
        ]
    )
    rev = by_sha(snap)["a"]

    assert rev["superseded"] and not rev["complete"] and rev["last_job_s"] is None
    assert rev["first_failure_s"] == 1148
    (line,) = [
        line
        for line in ci_baseline.report(snap).splitlines()
        if "first failure" in line
    ]
    assert "n=1    p50=  1148" in line and "0 unfinished without a failure" in line


def test_cancelled_revision_without_a_failure_stays_untimed():
    snap = snapshot(
        [
            run(
                "CI",
                "a",
                0,
                [job("Lint package", 0, 5, 60, "cancelled")],
                conclusion="cancelled",
            ),
            run("CI", "b", 60, [job("Lint package", 60, 65, 120)]),
        ]
    )

    assert by_sha(snap)["a"]["first_failure_s"] is None
    assert "1 unfinished without a failure left out" in ci_baseline.report(snap)


def test_reruns_repeats_and_cancellations_stay_distinct():
    """
    GIVEN a superseded revision, a rerun revision, a label repeat and a clean six-workflow revision
    WHEN measuring them
    THEN only the clean one is in the six-workflow sample, and each kind is counted on its own
    """
    superseded = [
        run(
            "CI",
            "old",
            0,
            [job("Lint package", 0, 5, 40, "cancelled")],
            conclusion="cancelled",
        )
    ]
    rerun = six_workflows("rerun", 100)
    rerun[0]["attempts"] = 2
    rerun[0]["jobs"].append(job("Lint package", 300, 305, 400, attempt=2))
    labelled = six_workflows("labelled", 1000)
    labelled.append(
        run(
            "Changelog check",
            "labelled",
            1500,
            [job("check-changelog", 1500, 1505, 1510)],
        )
    )
    clean = six_workflows("clean", 2000)
    snap = snapshot(superseded + rerun + labelled + clean)
    revs = by_sha(snap)

    assert revs["old"]["superseded"] and not revs["old"]["complete"]
    assert revs["old"]["cancelled_execution_s"] == 35
    assert revs["rerun"]["reruns"] == 1
    # Timing comes from the first attempt; the rerun only adds runner time
    assert revs["rerun"]["last_job_s"] == 100
    assert (
        revs["rerun"]["all_attempts_execution_s"] - revs["rerun"]["execution_s"] == 95
    )
    assert revs["labelled"]["repeats"] == 1 and revs["labelled"]["last_job_s"] == 100
    assert [r["head_sha"] for r in ci_baseline.matched_sample(list(revs.values()))] == [
        "clean"
    ]
    assert (
        "left out: 0 cancelled, 0 still running, 1 with label/reopen repeats"
        in ci_baseline.report(snap)
    )


def test_six_workflow_sample_needs_launches_within_30_seconds():
    """
    GIVEN a revision whose last workflow started 31 seconds after the first
    WHEN building the six-workflow sample
    THEN the revision is left out
    """
    runs = six_workflows("late")
    runs[-1]["created_at"] = at(31)

    assert ci_baseline.matched_sample(ci_baseline.revisions(snapshot(runs))) == []


def test_draft_runs_are_left_out_once_the_pr_is_ready():
    """
    GIVEN a draft PR whose CI skipped every job, marked ready on the same SHA an hour later
    WHEN measuring the revision
    THEN timing starts at the ready runs and the draft runs count as repeats
    """
    draft = [
        run("CI", "a", 0, [job("Lint package", 0, None, 2, "skipped")]),
        run("Changelog check", "a", 0, [job("check-changelog", 0, 5, 20)]),
    ]
    ready = [run("CI", "a", 3600, [job("Lint package", 3600, 3610, 3700)])]
    (rev,) = ci_baseline.revisions(snapshot(draft + ready))

    assert rev["ready"] and rev["complete"]
    assert rev["workflows"] == ["CI"]
    assert rev["last_job_s"] == 100
    assert rev["repeats"] == 2


def test_a_never_ready_draft_is_not_ready():
    (rev,) = ci_baseline.revisions(
        snapshot([run("CI", "a", 0, [job("Lint package", 0, None, 2, "skipped")])])
    )

    assert not rev["ready"]


def test_label_change_that_cancels_the_changelog_check_keeps_the_revision():
    """
    GIVEN a Changelog check run cancelled by a label change, replaced by a run that passed
    WHEN measuring the revision
    THEN the replacement run counts and the revision is timed
    """
    runs = six_workflows("a")
    runs[-1]["conclusion"] = "cancelled"
    runs[-1]["jobs"] = [job("check-changelog", 0, 2, 3, "cancelled")]
    runs.append(run("Changelog check", "a", 4, [job("check-changelog", 4, 6, 30)]))
    (rev,) = ci_baseline.revisions(snapshot(runs))

    assert not rev["cancelled"] and rev["complete"]
    assert rev["repeats"] == 1
    assert rev["cancelled_execution_s"] == 1


def test_cancelled_first_attempt_is_not_timed_even_if_a_rerun_passed():
    """
    GIVEN a CI run whose first attempt was cancelled, then rerun to success
    WHEN measuring the revision
    THEN it counts as cancelled, not as a fast revision
    """
    jobs = [
        job("Lint package", 0, 5, 120, "cancelled"),
        job("Lint package", 200, 205, 400, attempt=2),
    ]
    (rev,) = ci_baseline.revisions(snapshot([run("CI", "a", 0, jobs, attempts=2)]))

    assert rev["cancelled"] and not rev["complete"] and rev["last_job_s"] is None


def test_a_run_that_has_not_finished_is_not_timed():
    """
    GIVEN a CI run still in progress whose created jobs all finished, and a queued run with no job yet
    WHEN measuring the revision
    THEN the revision is incomplete
    """
    runs = [
        run(
            "CI",
            "a",
            0,
            [job("Lint package", 0, 5, 50)],
            status="in_progress",
            conclusion=None,
        ),
        run("Packages", "a", 0, [], status="queued", conclusion=None),
    ]
    (rev,) = ci_baseline.revisions(snapshot(runs))

    assert not rev["complete"] and rev["last_job_s"] is None


def test_approval_wait_is_reported_apart_from_ci_time():
    """
    GIVEN a fork run created at push time whose jobs only started after a maintainer approved it
    WHEN measuring the revision
    THEN the wait is reported on its own and the timings start at the first job
    """
    runs = [run("CI", "a", 0, [job("Lint package", 7200, 7210, 7300)])]
    (rev,) = ci_baseline.revisions(
        snapshot(runs, pulls={"1": {"fork": True, "change_types": ["python"]}})
    )

    assert rev["approval_wait_s"] == 7200
    assert rev["last_job_s"] == 100
    assert rev["dependency_s"] == 0


def test_runs_are_credited_to_the_pr_open_at_the_time():
    """
    GIVEN two PRs that reused one branch name, and a run listing a PR of another repository
    WHEN collecting
    THEN each run goes to the ggshield PR that was open when it was created
    """

    def api_run(run_id, created, pull_requests=()):
        return {
            "id": run_id,
            "name": "CI",
            "event": "pull_request",
            "head_branch": "fix",
            "head_sha": f"sha{run_id}",
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
            "created_at": created,
            "run_started_at": created,
            "html_url": f"https://example.test/{run_id}",
            "head_repository": {"full_name": "o/r"},
            "pull_requests": list(pull_requests),
        }

    def api_pr(number, created):
        return {
            "number": number,
            "created_at": created,
            "updated_at": "2026-12-16T23:00:00Z",
            "draft": False,
            "labels": [],
            "html_url": f"https://example.test/pull/{number}",
            "head": {"ref": "fix", "repo": {"full_name": "o/r"}},
        }

    foreign = {
        "number": 3,
        "base": {"sha": "x", "repo": {"url": "https://api.github.com/repos/someone/r"}},
    }
    runs_url = "/repos/o/r/actions/runs?per_page=100&created=2026-12-16T00:00:00Z..2026-12-16T23:59:59Z"
    pages = {
        runs_url: {
            "data": {
                "total_count": 2,
                "workflow_runs": [
                    api_run(1, "2026-12-16T01:00:00Z", [foreign]),
                    api_run(2, "2026-12-16T05:00:00Z"),
                ],
            },
            "next": None,
        },
        "/repos/o/r/pulls?state=all&sort=updated&direction=desc&per_page=100": {
            "data": [
                api_pr(20, "2026-12-16T04:00:00Z"),
                api_pr(10, "2026-12-15T00:00:00Z"),
            ],
            "next": None,
        },
        "/repos/o/r/actions/runs/1/jobs?filter=all&per_page=100": {
            "data": {"jobs": []},
            "next": None,
        },
        "/repos/o/r/actions/runs/2/jobs?filter=all&per_page=100": {
            "data": {"jobs": []},
            "next": None,
        },
        "/repos/o/r/pulls/10/files?per_page=100": {
            "data": [{"filename": "ggshield/x.py"}],
            "next": None,
        },
        "/repos/o/r/pulls/20/files?per_page=100": {
            "data": [{"filename": "rust/x.rs"}],
            "next": None,
        },
        "/repos/o/r/branches/main": {"data": {"protection": None}, "next": None},
        "/repos/o/r/commits/sha1/statuses?per_page=100": {
            "data": [api_status("success"), dict(context="other")],
            "next": None,
        },
    }
    replayed, _ = replay(pages)

    def get(url: str) -> Tuple[Any, Optional[str]]:
        if url == "/repos/o/r/commits/sha2/statuses?per_page=100":
            raise urllib.error.HTTPError(url, 422, "No commit found", None, None)
        return replayed(url)

    snap = ci_baseline.collect(
        get,
        "o/r",
        ci_baseline.parse_bound("2026-12-16"),
        ci_baseline.parse_bound("2026-12-17"),
        threads=1,
    )

    assert [(r["id"], r["pr"]) for r in snap["runs"]] == [(1, 10), (2, 20)]
    assert snap["required_checks"] is None
    # Only heads the gate judged keep a status, and only the gate's; a head gone since is skipped
    assert snap["gate"] == {"sha1": gate_status("success")}


def test_runner_minutes_per_revision_include_retries_and_push_runs():
    """
    GIVEN a revision with a rerun, and a push run on the same SHA
    WHEN measuring the revision
    THEN its summed runner time counts every attempt of every workflow and event
    """
    pr_run = run(
        "CI",
        "a",
        0,
        [
            job("Lint package", 0, 0, 600),
            job("Lint package", 700, 700, 1000, attempt=2),
        ],
    )
    push_run = run("Packages", "a", 0, [job("build", 0, 0, 120)])
    push_run["event"] = "push"
    (rev,) = ci_baseline.revisions(snapshot([pr_run, push_run]))

    assert rev["execution_s"] == 600
    assert rev["total_runner_s"] == 600 + 300 + 120


def test_ci_table_matches_companions_launched_with_ci():
    """
    GIVEN pull request CI runs with clean, rerun and late companions, a cancelled CI run and a push CI run
    WHEN building the CI workflow table
    THEN only first attempts that ended in success or failure count, and only clean companions match
    """
    clean = [
        run("CI", "clean", 0, [job("Lint package", 0, 30, 600)]),
        run("Packages", "clean", 10, [job("build", 10, 20, 900)]),
    ]
    rerun_companion = [
        run("CI", "rerun", 0, [job("Lint package", 0, 30, 300, "failure")]),
        run("Packages", "rerun", 5, [job("build", 5, 20, 100)], attempts=2),
    ]
    cancelled = [
        run(
            "CI",
            "cancelled",
            0,
            [job("Lint package", 0, 5, 50, "cancelled")],
            conclusion="cancelled",
        )
    ]
    push = run("CI", "push", 0, [job("Lint package", 0, 5, 50)])
    push["event"] = "push"
    snap = snapshot(clean + rerun_companion + cancelled + [push])

    rows = {r["id"].split("/")[1]: r for r in ci_baseline.ci_workflow_runs(snap)}

    assert sorted(rows) == ["clean", "rerun"]
    assert (
        rows["clean"]["elapsed_s"],
        rows["clean"]["matched_elapsed_s"],
        rows["clean"]["runner_s"],
    ) == (600, 900, 570)
    assert rows["rerun"]["matched_elapsed_s"] is None
    table = ci_baseline.ci_table(snap, [(at(0), at(86400))])
    assert "7m30s (n=2)" in table[-1] and "15m00s (n=1)" in table[-1]


def test_ci_table_never_matches_a_reporting_workflow():
    docker = run(
        "Docker unstable", "a", 0, [job("Push Docker image", 0, None, 0, "skipped")]
    )
    ci = run("CI", "a", 0, [job("Lint package", 0, 30, 600)])

    (row,) = ci_baseline.ci_workflow_runs(snapshot([ci, docker]))

    assert row["matched_elapsed_s"] is None


def test_ci_table_leaves_out_draft_runs():
    draft = run("CI", "draft", 0, [job("Lint package", 0, None, 2, "skipped")])

    assert ci_baseline.ci_workflow_runs(snapshot([draft])) == []


def test_a_ci_run_without_jobs_is_not_a_draft():
    """
    GIVEN a ready revision whose later CI run failed to start and has no jobs
    WHEN measuring the revision
    THEN the earlier runs still count
    """
    runs = [
        run("CI", "a", 0, [job("Lint package", 0, 5, 50)]),
        run("CI", "a", 600, [], conclusion="startup_failure"),
    ]
    (rev,) = ci_baseline.revisions(snapshot(runs))

    assert rev["ready"] and rev["last_job_s"] == 50


def test_ci_table_leaves_out_runs_that_failed_to_start():
    """
    GIVEN a CI run that failed before creating any job, next to a timed one
    WHEN building the CI table
    THEN only the timed run counts, never a 0s run
    """
    snap = snapshot(
        [
            run("CI", "a", 0, [], conclusion="failure"),
            run("CI", "b", 0, [job("Lint package", 0, 5, 300)]),
        ]
    )

    assert [r["elapsed_s"] for r in ci_baseline.ci_workflow_runs(snap)] == [300]


@pytest.mark.parametrize(
    ("attempts", "conclusion", "jobs", "expected"),
    [
        (1, "timed_out", [job("x", 0, 1, 2, "timed_out")], "failure"),
        (1, "success", [job("x", 0, 1, 2)], "success"),
        (1, "failure", [], None),
        (2, "success", [], None),
        (2, "success", [job("x", 0, 1, 2, "timed_out")], "failure"),
        (2, "success", [job("x", 0, 1, 2, "cancelled")], "cancelled"),
    ],
)
def test_first_attempt_conclusion(attempts, conclusion, jobs, expected):
    the_run = run("CI", "a", 0, jobs, conclusion=conclusion, attempts=attempts)

    assert ci_baseline.first_attempt_conclusion(the_run) == expected


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        (["ggshield/cmd/x.py", "changelog.d/x.md"], ["python"]),
        (["rust/Cargo.lock", "rust/src/main.rs"], ["dependencies", "rust"]),
        (["doc/dev/x.md", "README.md"], ["docs"]),
        (
            [".github/workflows/ci.yml", ".github/actions/build-wheel/action.yml"],
            ["ci", "packaging"],
        ),
        (["changelog.d/x.md"], ["changelog"]),
        (["Makefile"], ["other"]),
    ],
)
def test_classify(files, expected):
    assert ci_baseline.classify(files) == expected


@pytest.mark.parametrize(
    ("code", "headers", "expected"),
    [
        (403, {"Retry-After": "30"}, 30),
        (502, {}, 20),
        (429, {}, 20),
        (404, {}, None),
        (403, {"X-RateLimit-Remaining": "12"}, None),
    ],
)
def test_retry_delay(code, headers, expected):
    err = urllib.error.HTTPError(
        "https://api.github.com/x", code, "error", headers, None
    )

    assert ci_baseline.retry_delay(err, attempt=2) == expected


def test_retry_delay_waits_for_the_rate_limit_reset(monkeypatch):
    monkeypatch.setattr(ci_baseline.time, "time", lambda: 1000.0)
    headers = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1100"}
    err = urllib.error.HTTPError(
        "https://api.github.com/x", 403, "error", headers, None
    )

    assert ci_baseline.retry_delay(err, attempt=0) == 101


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"X-RateLimit-Remaining": "1999", "X-RateLimit-Reset": "1100"}, 101),
        ({"X-RateLimit-Remaining": "1999", "X-RateLimit-Reset": "990"}, 60),
        ({"X-RateLimit-Remaining": "2000", "X-RateLimit-Reset": "1100"}, None),
        ({}, None),
    ],
)
def test_floor_delay_keeps_calls_for_other_clients(monkeypatch, headers, expected):
    monkeypatch.setattr(ci_baseline.time, "time", lambda: 1000.0)

    assert ci_baseline.floor_delay(headers, keep_remaining=2000) == expected


def test_percentile_interpolates_between_ranks():
    assert ci_baseline.percentile([4, 1, 3, 2], 0.5) == 2.5
    assert ci_baseline.percentile(list(range(1, 11)), 0.9) == pytest.approx(9.1)
    assert ci_baseline.percentile([], 0.5) is None


@pytest.mark.parametrize(
    "jobs, verdict",
    [
        ([job("Lint package", 0, 5, 100)], "success"),
        ([job("Lint package", 0, 5, 100, "skipped")], "success"),
        ([job("Lint package", 0, 5, 100, "cancelled")], "failure"),
        # A rerun replaces the first attempt
        (
            [
                job("Lint package", 0, 5, 100, "failure"),
                job("Lint package", 200, 205, 300, attempt=2),
            ],
            "success",
        ),
        (
            [
                job("Lint package", 0, 5, 100),
                job("Lint package", 200, 205, None, attempt=2),
            ],
            None,
        ),
        # A required check that never reported is no verdict, never a green one
        ([job("Other", 0, 5, 100)], None),
    ],
)
def test_legacy_verdict(jobs, verdict):
    runs = [run("CI", "a", 0, jobs)]
    assert ci_baseline.legacy_verdict(runs, {"Lint package"}) == verdict


def test_legacy_verdict_takes_the_latest_run():
    """A label change repeats Changelog check: the repeat decides."""
    runs = [
        run("Changelog check", "a", 0, [job("check-changelog", 0, 5, 10, "failure")]),
        run("Changelog check", "a", 60, [job("check-changelog", 60, 65, 70)]),
    ]
    assert ci_baseline.legacy_verdict(runs, {"check-changelog"}) == "success"


def test_legacy_verdict_takes_a_rerun_of_an_earlier_run():
    """A rerun of the first run, after a repeat failed, is what GitHub shows."""
    first = job("check-changelog", 0, 5, 10, "failure")
    rerun = job("check-changelog", 120, 125, 130, attempt=2)
    runs = [
        run("Changelog check", "a", 0, [first, rerun], attempts=2),
        run(
            "Changelog check", "a", 60, [job("check-changelog", 60, 65, 70, "failure")]
        ),
    ]
    assert ci_baseline.legacy_verdict(runs, {"check-changelog"}) == "success"


@pytest.mark.parametrize(
    "states, decided",
    [
        # Newest first: a repeat of the same verdict keeps the first one's time
        (["success", "pending", "success", "pending"], 2),
        # A red verdict turned green is timed from the green one
        (["success", "pending", "failure", "pending"], 0),
        (["pending", "success"], 0),
    ],
)
def test_gate_decision_times_the_first_post_of_its_verdict(states, decided):
    statuses = [api_status(state, offset=1000 - i) for i, state in enumerate(states)]
    statuses.insert(1, dict(context="other", state="failure"))
    result = ci_baseline.gate_decision(statuses)
    assert result == gate_status(states[0], offset=1000 - decided)


@pytest.mark.parametrize(
    "state, description, verdict",
    [
        ("success", "All 9 planned checks passed", "success"),
        ("failure", "1 failed: ci/lint", "failure"),
        ("error", "The gate failed: see its run", "failure"),
        ("pending", "Waiting for 2: ci/lint, rust/rust", None),
        ("failure", "Superseded: the pull request head is now abc", None),
        ("pending", "Draft: the checks run once the pull request is ready", None),
    ],
)
def test_gate_verdict(state, description, verdict):
    assert ci_baseline.gate_verdict(gate_status(state, description)) == verdict


def test_shadow_pairs_the_gate_with_the_legacy_checks():
    """
    GIVEN ready revisions the gate and the legacy checks judged alike and differently
    WHEN reporting
    THEN each pair is counted, each disagreement is listed, and unjudged heads are not paired
    """
    red_lint = [job("Lint package", 0, 5, 100, "failure")]
    runs = (
        six_workflows("agree")
        + six_workflows("block", 1000)
        + six_workflows("miss", 2000, red_lint)
        + six_workflows("old", 3000)
        + six_workflows("none", 4000)
    )
    snap = snapshot(runs)
    snap["gate"] = {
        "agree": gate_status("success"),
        "block": gate_status("failure", "1 failed: perfbench/benchmark", 1300),
        "miss": gate_status("success", offset=2300),
        "old": gate_status("failure", "Superseded: the pull request head is now x"),
    }
    text = ci_baseline.report(snap)

    assert "paired 3 (target 30)  working days 1 (target 5)" in text
    assert "no gate status 1  superseded or draft 1  unfinished 0" in text
    assert (
        "both green 1  both red 0  gate green, legacy red 1 (target 0)"
        "  gate red, legacy green 1"
    ) in text
    assert "gate red, legacy green, by gate finding: perfbench/benchmark 1" in text
    assert "GATE GREEN, LEGACY RED: PR #1 miss " in text
    assert "gate red, legacy green: PR #1 block " in text
    assert "change types: python 3" in text
    revs = by_sha(snap)
    assert (revs["agree"]["required_s"], revs["agree"]["gate_s"]) == (100, 200)
    # The disagreements, cut short by the gate's first failure, are not timed
    assert "Both green, 1 timed" in text
    assert "  gate verdict            n=1    p50=   200" in text


def test_shadow_pairs_once_the_gate_is_a_required_check():
    """Rollout step 2 adds CI passed to the required checks: it is not a legacy job."""
    snap = snapshot(six_workflows("a"), required=("Lint package", "CI passed"))
    snap["gate"] = {"a": gate_status("success")}

    (rev,) = ci_baseline.revisions(snap)

    assert (rev["legacy_verdict"], rev["required_s"]) == ("success", 100)
    assert "paired 1 (target 30)" in ci_baseline.report(snap)


def test_merge_keeps_the_latest_snapshot_of_each_run():
    """Daily snapshots overlap: a run still going in one is complete in the next."""
    running = run("CI", "a", 0, [job("Lint package", 0, 5, None)], status="in_progress")
    done = run("CI", "a", 0, [job("Lint package", 0, 5, 100)])
    first, second = snapshot([running]), snapshot([done])
    second["since"], second["until"] = at(86400), at(2 * 86400)
    first["gate"], second["gate"] = {}, {"a": gate_status("success")}

    merged = ci_baseline.merge([first, second])

    assert merged["runs"] == [done]
    assert (merged["since"], merged["until"]) == (at(0), at(2 * 86400))
    assert merged["gate"] == {"a": gate_status("success")}


def test_report_marks_small_groups_as_insufficient_data():
    text = ci_baseline.report(snapshot(six_workflows("a")), min_sample=2)
    assert "  last applicable job     n=1    insufficient data" in text
    assert "insufficient data" not in ci_baseline.report(snapshot(six_workflows("a")))


def test_shadow_tells_a_planner_change_from_a_real_red():
    """
    GIVEN two revisions the gate failed while the legacy checks passed
    WHEN the planner changed on main after the first started and before the gate judged it
    THEN only the first counts as a red the plan change caused
    """
    snap = snapshot(six_workflows("old") + six_workflows("new", 1000))
    snap["gate"] = {
        "old": gate_status("failure", "1 failed: ci/new_job", 500),
        "new": gate_status("failure", "1 failed: perfbench/benchmark", 1500),
    }
    text = ci_baseline.report(snap, plan_changes=[at(300)])

    assert "gate red, legacy green 2 (plan changed under the run 1)" in text
    assert "PR #1 old (plan changed under the run) 1 failed: ci/new_job" in text
    assert "PR #1 new 1 failed: perfbench/benchmark" in text


def test_plan_changes_are_the_merge_times_in_utc(tmp_path: Path):
    def git(*args: str, date: str = "2026-12-18T09:50:35+01:00") -> None:
        env = {
            "GIT_COMMITTER_DATE": date,
            "GIT_AUTHOR_DATE": date,
            # A developer's commit.gpgsign or hooks must not apply
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
        }
        subprocess.run(
            [
                "git",
                "-C",
                str(tmp_path),
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                *args,
            ],
            check=True,
            capture_output=True,
            env={**os.environ, **env},
        )

    git("init", "-q", "-b", "main")
    (tmp_path / "README").write_text("x")
    git("add", "README")
    git("commit", "-q", "-m", "start", date="2026-12-01T00:00:00Z")
    planner = tmp_path / ci_baseline.PLANNER
    planner.parent.mkdir(parents=True)
    planner.write_text("x")
    git("add", ".")
    git("commit", "-q", "-m", "planner")

    assert ci_baseline.plan_changes(str(tmp_path), "main") == ["2026-12-18T08:50:35Z"]


def legacy_runs(sha: str, failing: str = "") -> List[Dict[str, Any]]:
    """The six workflows with every legacy required check, the Docker push skipped as on PRs."""
    *ci_checks, docker = ci_baseline.LEGACY_CHECKS
    ci_jobs = [
        job(name, 0, 5, 100, "failure" if name == failing else "success")
        for name in ci_checks
    ]
    return six_workflows(sha, ci_jobs=ci_jobs) + [
        run("Docker unstable", sha, 0, [job(docker, 0, None, 0, "skipped")])
    ]


def test_report_fails_on_a_false_green(tmp_path: Path):
    snap = snapshot(legacy_runs("a", failing="Lint package"))
    snap["gate"] = {"a": gate_status("success")}
    path = tmp_path / "snap.json"
    path.write_text(json.dumps(snap))

    assert ci_baseline.main(["report", str(path)]) == 0
    assert ci_baseline.main(["report", str(path), "--fail-on-false-green", at(0)]) == 1
    # A miss reported on an earlier day fails that day's run only
    assert ci_baseline.main(["report", str(path), "--fail-on-false-green", at(1)]) == 0


def test_a_false_green_is_found_once_the_gate_is_the_required_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    """
    GIVEN a snapshot collected when branch protection requires only the gate and the Docker push
    WHEN a legacy check is red on a revision the gate passed
    THEN the report still flags it, and times the legacy checks as before the switch
    """
    snap = snapshot(
        legacy_runs("a", failing="Lint package") + legacy_runs("b"),
        required=(
            ci_baseline.GATE_CONTEXT,
            "Push Docker image to Docker Hub and GitHub Packages",
        ),
    )
    snap["gate"] = {"a": gate_status("success"), "b": gate_status("success")}
    path = tmp_path / "snap.json"
    path.write_text(json.dumps(snap))

    assert ci_baseline.main(["report", str(path), "--fail-on-false-green", at(0)]) == 1
    assert "gate green, legacy red 1 (target 0)" in capsys.readouterr().out
    revs = tmp_path / "revs.json"
    ci_baseline.main(["report", str(path), "--json", str(revs)])
    assert [r["required_s"] for r in json.loads(revs.read_text())] == [100, 100]


def test_snapshots_come_only_from_the_monitor_runs_on_main():
    """
    GIVEN newer runs that upload a snapshot artifact without being the scheduled monitor
    WHEN choosing where to download each snapshot from
    THEN only scheduled or dispatched runs of ci-monitor.yml on main in this repository count
    """

    def monitor_run(run_id, **overrides):
        return {
            "id": run_id,
            "event": "schedule",
            "path": ".github/workflows/ci-monitor.yml",
            "head_branch": "main",
            "head_repository": {"full_name": "o/r"},
            **overrides,
        }

    forged = [
        monitor_run(9, event="pull_request", head_repository={"full_name": "fork/r"}),
        monitor_run(8, event="pull_request"),
        monitor_run(7, head_repository={"full_name": "fork/r"}),
        monitor_run(6, head_branch="topic"),
        monitor_run(5, path=".github/workflows/other.yml"),
    ]
    trusted = [monitor_run(4, event="workflow_dispatch"), monitor_run(3)]

    def artifacts(*names, expired=False):
        return {"artifacts": [{"name": n, "expired": expired} for n in names]}

    pages = {
        "/repos/o/r/actions/workflows/ci-monitor.yml/runs?branch=main&per_page=100": {
            "data": {"workflow_runs": forged + trusted},
            "next": None,
        },
        "/repos/o/r/actions/runs/4/artifacts": {
            "data": artifacts("ci-snapshot-2", "ci-snapshot-old", expired=False),
            "next": None,
        },
        "/repos/o/r/actions/runs/3/artifacts": {
            "data": artifacts("ci-snapshot-1"),
            "next": None,
        },
    }
    pages.update(
        {
            f"/repos/o/r/actions/runs/{run['id']}/artifacts": {
                "data": artifacts("ci-snapshot-1", "ci-snapshot-2", "ci-snapshot-3"),
                "next": None,
            }
            for run in forged
        }
    )
    get, calls = replay(pages)

    found = ci_baseline.snapshot_runs(
        get, "o/r", ["ci-snapshot-1", "ci-snapshot-2", "ci-snapshot-3"]
    )

    assert found == {"ci-snapshot-2": 4, "ci-snapshot-1": 3}
    # The artifacts of untrusted runs are never even listed
    assert not any(f"/runs/{run['id']}/" in url for run in forged for url in calls)


def revisions_ending_at(end: int, count: int, start: int) -> List[Dict[str, Any]]:
    """`count` revisions whose required job ends `end` seconds after it is created."""
    runs = []
    for i in range(count):
        t = start + i * 1000
        runs += six_workflows(
            f"s{start}-{i}", t, [job("Lint package", t, t + 5, t + end)]
        )
    return runs


@pytest.mark.parametrize(
    "end, regressed",
    [
        (
            130,
            [
                "feedback p90, OS ubuntu",
                "feedback p90, all",
                "feedback p90, change type python",
            ],
        ),
        # 19% is under the threshold
        (119, []),
    ],
)
def test_regressions_against_the_previous_window(end, regressed):
    baseline = ci_baseline.revisions(snapshot(revisions_ending_at(100, 10, 0)))
    current = ci_baseline.revisions(snapshot(revisions_ending_at(end, 10, 0)))

    lines = ci_baseline.regressions(current, baseline, 10, "the previous window")

    assert [
        line.split(":")[0].strip() for line in lines[1:] if line != "  none"
    ] == regressed
    assert "(0 groups with insufficient data)" in lines[0]


def test_regressions_need_the_minimum_sample_in_both_windows():
    baseline = ci_baseline.revisions(snapshot(revisions_ending_at(100, 9, 0)))
    current = ci_baseline.revisions(snapshot(revisions_ending_at(200, 10, 0)))

    lines = ci_baseline.regressions(current, baseline, 10, "the previous window")

    assert lines[1:] == ["  none"]
    assert "(5 groups with insufficient data)" in lines[0]


def run_regressions(
    tmp_path: Path, runs, since: int, baseline_since: int = 0, until: int = 86400
) -> int:
    path = tmp_path / "snap.json"
    path.write_text(json.dumps(snapshot(runs)))
    return ci_baseline.main(
        ["regressions", str(path), "--reference-since", at(0)]
        + ["--baseline-since", at(baseline_since), "--since", at(since)]
        + ["--until", at(until)]
    )


WEEK = 7 * 86400


def weekly(*p90s: int) -> List[Dict[str, Any]]:
    """Ten revisions a week, week k ending its required job p90s[k] seconds after it starts."""
    runs: List[Dict[str, Any]] = []
    for week, end in enumerate(p90s):
        runs += revisions_ending_at(end, 10, week * WEEK)
    return runs


def sections(out: str) -> Dict[str, List[str]]:
    return {block.split(":")[0]: block.splitlines()[1:] for block in out.split("\n\n")}


def test_the_reference_pools_the_days_from_reference_since(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    # A slow week before --reference-since stays out of the pooled reference
    runs = weekly(200, 100, 100, 100, 130)
    path = tmp_path / "snap.json"
    path.write_text(json.dumps(snapshot(runs)))
    args = ["regressions", str(path), "--baseline-since", at(3 * WEEK)]
    args += ["--since", at(4 * WEEK), "--until", at(5 * WEEK)]

    assert ci_baseline.main(args + ["--reference-since", at(WEEK)]) == 1
    found = sections(capsys.readouterr().out)
    assert "  feedback p90, all: 130 against 100 (+30%)" in (
        found["Regressions against the 21 days before"]
    )
    ci_baseline.main(args + ["--reference-since", at(0)])
    assert sections(capsys.readouterr().out)[
        "Regressions against the 28 days before"
    ] == ["  none"]


def simulated(level, days: int = 90, per_day: int = 12, seed: int = 1):
    """Revisions of CI with lognormal noise around level(day), one list per day."""
    rng = random.Random(seed)
    return [
        [
            {
                "ready": True,
                "complete": True,
                "change_types": ["python"],
                "last_job_s": s,
                "total_runner_s": 3 * s,
                "platform_last_job_s": {"ubuntu-22.04": s},
            }
            for s in (
                600 * level(d) * rng.lognormvariate(0, 0.5) for _ in range(per_day)
            )
        ]
        for d in range(days)
    ]


def alert_days(data, first: int) -> List[bool]:
    """Whether the pooled comparison alerts, for each current window from day `first`."""
    flat = lambda days: [r for day in days for r in day]  # noqa: E731
    return [
        ci_baseline.regressions(flat(data[t : t + 7]), flat(data[t - 23 : t]), 10, "x")[
            1:
        ]
        != ["  none"]
        for t in range(first, len(data) - 7)
    ]


def test_steady_noisy_ci_rarely_alerts():
    alerts = alert_days(simulated(lambda d: 1.0), 23)
    assert sum(alerts) / len(alerts) < 0.15


def test_a_slow_drift_alerts_on_most_days():
    # 15% slower each week, which never crosses 20% week over week
    alerts = alert_days(simulated(lambda d: 1.15 ** (d / 7)), 23)
    assert sum(alerts) / len(alerts) > 0.5


def test_an_unfixed_regression_keeps_alerting_into_its_second_week():
    # 30% slower from day 40; the week-over-week check covers the first week
    alerts = alert_days(simulated(lambda d: 1.3 if d >= 40 else 1.0), 23)
    second_week = alerts[47 - 23 : 54 - 23]
    assert sum(second_week) >= 5


def test_regressions_cli_fails_only_on_a_regression(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    before = revisions_ending_at(100, 10, 0)

    assert (
        run_regressions(tmp_path, before + revisions_ending_at(130, 10, 50000), 40000)
        == 1
    )
    assert "  feedback p90, all: 130 against 100 (+30%)" in capsys.readouterr().out
    assert (
        run_regressions(tmp_path, before + revisions_ending_at(110, 10, 50000), 40000)
        == 0
    )
    # Revisions from --until on are left out
    late = revisions_ending_at(130, 10, 90000)
    assert run_regressions(tmp_path, before + late, 40000) == 0
    # Without a baseline in its window, nothing compares
    assert (
        run_regressions(tmp_path, before + revisions_ending_at(130, 10, 50000), 0) == 0
    )


def test_a_revision_belongs_to_the_window_it_started_in(tmp_path: Path):
    # Each baseline revision repeats after the cut, slower: still the same revisions.
    runs = revisions_ending_at(100, 10, 0)
    for i in range(10):
        t = 50000 + i * 1000
        runs += six_workflows(f"s0-{i}", t, [job("Lint package", t, t + 5, t + 300)])

    assert run_regressions(tmp_path, runs, 40000) == 0


def test_regressions_cli_without_a_snapshot_reports_insufficient_data(
    capsys: pytest.CaptureFixture[str],
):
    """
    GIVEN no snapshot, as when the day's collection failed
    WHEN comparing windows
    THEN the comparison says so plainly and does not fail on its own
    """
    args = ["regressions", "--reference-since", "2026-11-22", "--baseline-since"]
    args += ["2026-12-08", "--since", "2026-12-15", "--until", "2026-12-22"]

    assert ci_baseline.main(args) == 0
    assert capsys.readouterr().out == "Regressions: insufficient data, no snapshot\n"
