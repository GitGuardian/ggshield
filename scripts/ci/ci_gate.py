#!/usr/bin/env python3
"""Decide the `CI passed` commit status of a pull request head from its workflow runs.

The CI gate workflow runs this copy from the default branch, on workflow_run events: a pull
request can edit neither this script nor the plan it checks against, which plan_checks.py
computes again here from git. Each check the plan runs needs exactly one successful job in
the latest attempt of the latest pull_request run of its workflow for this head. Missing,
duplicate, skipped, cancelled, timed out or failed jobs are never green. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import plan_checks as pc


CONTEXT = "CI passed"
PASS, FAIL, PENDING = "pass", "fail", "pending"
# The label each workflow reads from its event, which can only let its check pass: a change
# newer than its latest run is pending. Labels set with a GITHUB_TOKEN start no workflow, so
# their changes do not count.
LABEL_WORKFLOWS = {"changelog-check.yml": "skip-changelog"}
TOKEN_BOT = "github-actions[bot]"
# Skipped by ci.yml when the GGSHIELD_CI_DISPATCHER repository variable is `source`.
DISPATCHER_CHECKS = ("ci/build_dispatcher_linux",)

# Job names by planner check ID, first full match wins. `{0}`, `{1}` are the groups;
# a trailing `*` matches any rest, for names that carry a matrix value the ID omits.
JOB_NAMES: List[Tuple[str, str]] = [
    (r"ci/lint", "Lint package"),
    (r"ci/build_dispatcher_linux", "Build dispatcher (ubuntu-22.04)"),
    (r"ci/build/([^/]+)/py(.+)", "Build and Test ({0}, {1})"),
    (r"ci/functest_api", "Functional tests (API)"),
    (r"ci/ai_hook_equivalence", "AI hook equivalence (Rust/Python)"),
    (r"ci/test_github_secret_scan_action", "Test GitHub action for `secret scan`"),
    (r"perfbench/benchmark", "Run performance benchmark"),
    (r"changelog-check/check-changelog", "check-changelog"),
    (r"rust/rust/(.+)", "Rust ({0})"),
    (r"wheels/[^/]+/(.+)", "wheel {0}"),
    (r"install-scripts/bats/(.+)", "bats ({0})"),
    (r"packages/build_os_packages/build_sdist", "build_os_packages / build_sdist"),
    (
        r"packages/build_os_packages/build_os_packages/(.+)",
        "build_os_packages / Build packages ({0}, *",
    ),
    (
        r"packages/build_os_packages/build_macos_windows_packages/(.+)",
        "build_os_packages / Build packages ({0})",
    ),
    (
        r"packages/build_os_packages/linux_package_smoke_tests/([^/]+)/(.+)",
        "build_os_packages / linux_package_smoke_tests ({0}, {1})",
    ),
    (
        r"packages/build_os_packages/rhel7_package_smoke_test/(.+)",
        "build_os_packages / rhel7_package_smoke_test ({0})",
    ),
    (
        r"packages/build_os_packages/scan_vulnerabilities/scan_vulnerabilities",
        "build_os_packages / scan_vulnerabilities / Scan built packages for vulnerabilities",
    ),
]


def job_name(check_id: str) -> Optional[str]:
    for regex, name in JOB_NAMES:
        match = re.fullmatch(regex, check_id)
        if match:
            return name.format(*match.groups())
    return None


def name_matches(name: str, pattern: str) -> bool:
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    if name.endswith("..."):
        # GitHub cuts job names at 120 characters.
        return len(name) >= 100 and pattern.startswith(name[:-3])
    return name == pattern


def workflow_of(run: dict) -> str:
    return run["path"].split("@")[0].rsplit("/", 1)[-1]


def latest_runs(snapshot: dict, workflows: set) -> Dict[str, dict]:
    """The newest pull_request run of each workflow for this head and head repository.

    Label events in the same second can make the concurrency group of a label workflow keep
    an older run and cancel the newest: there the newest run not cancelled counts, with the
    newest run in `superseded_by` when that one is newer.
    """
    pr = snapshot["pull_request"]
    head_repo = (pr["head"].get("repo") or {}).get("full_name")
    candidates: Dict[str, List[dict]] = {}
    for run in snapshot["runs"]:
        workflow = workflow_of(run)
        if (
            workflow not in workflows
            or run["event"] != "pull_request"
            or run["head_sha"] != pr["head"]["sha"]
            or (run.get("head_repository") or {}).get("full_name") != head_repo
        ):
            continue
        candidates.setdefault(workflow, []).append(run)
    latest: Dict[str, dict] = {}
    for workflow, runs in candidates.items():
        newest = max(runs, key=lambda r: r["run_number"])
        kept = newest
        if workflow in LABEL_WORKFLOWS:
            kept = max(
                runs, key=lambda r: (r["conclusion"] != "cancelled", r["run_number"])
            )
        latest[workflow] = kept if kept is newest else dict(kept, superseded_by=newest)
    return latest


def _entry(check_id, decision, result, why, url=None, **extra) -> dict:
    return dict(
        id=check_id, decision=decision, result=result, why=why, url=url, **extra
    )


def judge(check: dict, run: Optional[dict], matched: List[dict]) -> dict:
    """Apply the decision table to one planned check."""
    check_id, decision = check["id"], check["decision"]
    if decision == "reuse":
        run_id = (check.get("evidence") or {}).get("run_id")
        if not run_id:
            return _entry(check_id, decision, FAIL, "reuse without evidence")
        return _entry(
            check_id, decision, PASS, "reused a verified result", run_id=run_id
        )
    if decision == "inapplicable":
        for job in matched:
            if job["status"] == "completed" and job["conclusion"] not in (
                "success",
                "skipped",
            ):
                return _entry(
                    check_id,
                    decision,
                    FAIL,
                    f"planned as inapplicable, but the job ended {job['conclusion']}",
                    job.get("html_url"),
                )
        return _entry(check_id, decision, PASS, check.get("reason", "inapplicable"))
    if decision != "run":
        return _entry(check_id, decision, FAIL, f"unknown decision {decision!r}")
    if run is None:
        return _entry(
            check_id,
            decision,
            PENDING,
            f"no {check['workflow']} run yet",
            missing_run=check["workflow"],
        )
    if len(matched) > 1:
        return _entry(
            check_id,
            decision,
            FAIL,
            f"{len(matched)} jobs claim this check",
            run["html_url"],
        )
    if not matched:
        if run["status"] != "completed":
            return _entry(
                check_id, decision, PENDING, "job not started", run["html_url"]
            )
        return _entry(
            check_id,
            decision,
            FAIL,
            f"missing: the run ended {run['conclusion']} without this job",
            run["html_url"],
        )
    job = matched[0]
    if job["status"] != "completed":
        return _entry(
            check_id, decision, PENDING, f"job {job['status']}", job.get("html_url")
        )
    if job["conclusion"] == "success":
        return _entry(check_id, decision, PASS, "passed", job.get("html_url"))
    if job["conclusion"] == "skipped":
        return _entry(check_id, decision, FAIL, "unexpected skip", job.get("html_url"))
    return _entry(
        check_id, decision, FAIL, f"job ended {job['conclusion']}", job.get("html_url")
    )


def _plan_problem(plan: dict, head: str) -> Optional[str]:
    if not isinstance(plan, dict) or not isinstance(plan.get("checks"), list):
        return "malformed plan: no check list"
    if plan.get("head") != head:
        return f"the plan is for head {plan.get('head')!r}, not {head}"
    ids = [c.get("id") if isinstance(c, dict) else None for c in plan["checks"]]
    if not ids or None in ids or len(set(ids)) != len(ids):
        return "malformed plan: missing or duplicate check IDs"
    for check in plan["checks"]:
        if not isinstance(check.get("workflow"), str):
            return f"malformed plan: {check['id']} has no workflow"
    return None


def evaluate(plan: dict, snapshot: dict) -> dict:
    """Return the gate state (success, failure or pending) with one entry per decision."""
    pr = snapshot["pull_request"]
    head = pr["head"]["sha"]
    result = {"pr": pr["number"], "head": head, "draft": bool(pr.get("draft"))}
    problem = _plan_problem(plan, head)
    if problem:
        entry = _entry("plan", "run", FAIL, problem)
        return dict(result, state="failure", entries=[entry], runs={}, unplanned=[])

    checks = plan["checks"]
    changed = plan.get("workflows_changed_at") or {}
    stale = set()
    absent: List[Tuple[str, dict]] = []
    runs = latest_runs(snapshot, {c["workflow"] for c in checks})
    jobs = {w: snapshot["jobs"].get(str(r["id"]), []) for w, r in runs.items()}
    claimed = set()
    entries = []
    for check in checks:
        pattern = job_name(check["id"])
        if pattern is None:
            entries.append(
                _entry(check["id"], check["decision"], FAIL, "no job name known")
            )
            continue
        workflow = check["workflow"]
        matched = [
            (i, job)
            for i, job in enumerate(jobs.get(workflow, []))
            if name_matches(job["name"], pattern)
        ]
        claimed.update((workflow, i) for i, _ in matched)
        run = runs.get(workflow)
        entries.append(judge(check, run, [j for _, j in matched]))
        if not matched and check["decision"] == "run":
            absent.append((workflow, entries[-1]))
        # A run keeps the workflow file of its event, re-run or not: a job added to it on
        # the default branch after the run started cannot appear in it.
        if (
            not matched
            and check["decision"] == "run"
            and run
            and run["status"] == "completed"
            and run["conclusion"] != "cancelled"
            and run["created_at"] < (changed.get(workflow) or "")
        ):
            stale.add(workflow)

    # A job outside the plan still fails the gate; a running one keeps it pending.
    unplanned = []
    for workflow, run_jobs in jobs.items():
        for i, job in enumerate(run_jobs):
            if (workflow, i) in claimed:
                continue
            unplanned.append(job["name"])
            check_id = f"{workflow} / {job['name']}"
            if job["status"] != "completed":
                entries.append(
                    _entry(check_id, "unplanned", PENDING, f"job {job['status']}")
                )
            elif job["conclusion"] not in ("success", "skipped", "neutral"):
                entries.append(
                    _entry(
                        check_id,
                        "unplanned",
                        FAIL,
                        f"job outside the plan ended {job['conclusion']}",
                        job.get("html_url"),
                    )
                )

    for workflow, label in sorted(LABEL_WORKFLOWS.items()):
        last_label = max(
            (
                e["created_at"]
                for e in snapshot.get("label_events", [])
                if e["label"] == label and e.get("actor") != TOKEN_BOT
            ),
            default=None,
        )
        run = runs.get(workflow)
        if not run or not last_label:
            continue
        newest = run.get("superseded_by") or run
        if last_label > newest["created_at"]:
            entries.append(
                _entry(
                    workflow,
                    "run",
                    PENDING,
                    f"labels changed at {last_label}, after its latest run",
                )
            )
            continue
        # The kept run may have seen older labels than the cancelled newest one. Only the
        # label on the pull request now and a passing kept run make that harmless; else
        # re-running the cancelled run, which keeps the newest labels, settles it.
        current = {x["name"] for x in pr.get("labels") or []}
        failed = run["status"] == "completed" and run["conclusion"] != "success"
        if newest is not run and (label not in current or failed):
            entries.append(
                _entry(
                    workflow,
                    "run",
                    FAIL,
                    f"run #{newest['run_number']} was cancelled and may have seen newer"
                    f" labels than run #{run['run_number']}: re-run it",
                    newest["html_url"],
                )
            )

    # Every run is done: a workflow that never started is missing, not late.
    if all(r["status"] == "completed" for r in runs.values()):
        # Past the filter limit the plan expects every workflow; one whose filter
        # matches no changed file may then rightly not start.
        paths = [f["path"] for f in plan.get("files") or []]
        unfiltered = len(paths) > pc.MAX_FILTERED_FILES
        for entry in entries:
            workflow = entry.pop("missing_run", None)
            if (
                workflow in pc.TRIGGERS
                and unfiltered
                and not pc.filter_starts(workflow, paths)
            ):
                entry.update(
                    result=PASS,
                    decision="inapplicable",
                    why=f"{workflow} did not start: no changed file passes its path filter",
                )
            elif workflow:
                entry.update(
                    result=FAIL, why=entry["why"].replace("yet", "for this head")
                )

    results = {e["result"] for e in entries}
    if FAIL in results:
        state = "failure"
    elif PENDING in results or result["draft"]:
        state = "pending"
    else:
        state = "success"
    run_info = {
        w: {
            k: r.get(k)
            for k in (
                "id",
                "run_number",
                "run_attempt",
                "status",
                "conclusion",
                "html_url",
            )
        }
        for w, r in runs.items()
    }
    return dict(
        result,
        state=state,
        entries=entries,
        runs=run_info,
        unplanned=unplanned,
        stale=sorted(stale) if state != "success" else [],
        missing=sorted({w for w, e in absent if e["result"] != PASS}),
    )


def describe(result: dict) -> str:
    """The commit status description: at most 140 characters."""
    count = lambda r: [e for e in result["entries"] if e["result"] == r]  # noqa: E731
    failed, pending = count(FAIL), count(PENDING)
    if failed:
        text = f"{len(failed)} failed: " + ", ".join(e["id"] for e in failed)
    elif pending:
        text = f"Waiting for {len(pending)}: " + ", ".join(e["id"] for e in pending)
    elif result["draft"]:
        text = "Draft: the checks run once the pull request is ready"
    else:
        text = f"All {len(count(PASS))} planned checks passed"
    if result.get("stale"):
        text = (
            f"CI changed on main since this run: update the branch to re-run CI. {text}"
        )
    return text if len(text) <= 140 else text[:137] + "..."


def render_summary(result: dict, plan: Optional[dict] = None) -> str:
    md = pc._md
    lines = [
        f"## {CONTEXT}: {result['state']}",
        "",
        f"PR #{result['pr']}, head `{result['head'][:9]}`"
        + (", draft" if result["draft"] else "")
        + (
            f". Plan: {plan.get('mode')} mode, policy v{plan.get('policy_version')}"
            if isinstance(plan, dict)
            else ""
        )
        + f". {md(describe(result))}.",
        "",
    ]
    for workflow, run in sorted(result["runs"].items()):
        lines.append(
            f"- `{workflow}`: [run {run['id']}, attempt {run['run_attempt']}]({run['html_url']})"
            f" {run['status']}, {run['conclusion'] or 'no conclusion yet'}"
        )
    for title, wanted, folded in (
        ("Failed", FAIL, False),
        ("Pending", PENDING, False),
        ("Passed or permitted", PASS, True),
    ):
        rows = [e for e in result["entries"] if e["result"] == wanted]
        if not rows:
            continue
        lines += [
            "",
            (
                f"<details><summary>{title} ({len(rows)})</summary>"
                if folded
                else f"### {title} ({len(rows)})"
            ),
            "",
        ]
        lines += ["| Check | Decision | Why | Source |", "| --- | --- | --- | --- |"]
        for e in rows:
            source = f"[job]({e['url']})" if e.get("url") else ""
            if e.get("run_id"):
                source = f"run {e['run_id']}"
            lines.append(
                f"| `{md(e['id'])}` | {e['decision']} | {md(e['why'])} | {source} |"
            )
        if folded:
            lines += ["", "</details>"]
    if result["state"] != "success":
        lines += ["", "### To retry", ""]
        if result.get("stale"):
            runs = ", ".join(f"`{w}`" for w in result["stale"])
            lines.append(
                f"- {runs} changed on the default branch after its run started, which lacks"
                " the jobs added since: a re-run keeps the workflow file of the original"
                " event, so push a commit or update the branch."
            )
        lines.append(
            "- A failed, cancelled or timed out job: open its link and re-run the failed jobs,"
            " or push a new commit."
        )
        # A re-run cannot add a job to a stale workflow: only other workflows get this advice.
        if set(result.get("missing", [])) - set(result.get("stale", [])):
            lines.append("- A missing job or run: re-run the whole workflow run.")
        lines.append(
            "- Every completed run of a watched workflow evaluates this gate again."
        )
    return "\n".join(lines) + "\n"


# GitHub API


def api(path: str, token: str, method: str = "GET", body: Optional[dict] = None):
    """Call the REST API; follow `next` links and join list pages."""
    url = path if path.startswith("https://") else "https://api.github.com/" + path
    pages = []
    while url:
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            pages.append(json.loads(response.read() or b"null"))
            match = re.search(
                r'<([^>]+)>;\s*rel="next"', response.headers.get("Link") or ""
            )
            url = match.group(1) if match else None
    if len(pages) == 1:
        return pages[0]
    if all(isinstance(p, list) for p in pages):
        return [item for p in pages for item in p]
    key = next(k for k, v in pages[0].items() if isinstance(v, list))
    return {key: [item for p in pages for item in p[key]]}


def _pick(data: dict, *keys: str) -> dict:
    return {k: data.get(k) for k in keys}


def slim_pr(pr: dict) -> dict:
    side = lambda s: {  # noqa: E731
        "sha": pr[s]["sha"],
        "repo": (
            _pick(pr[s]["repo"], "full_name", "fork") if pr[s].get("repo") else None
        ),
    }
    return dict(
        _pick(pr, "number", "draft", "html_url"),
        labels=[{"name": label["name"]} for label in pr.get("labels") or []],
        head=side("head"),
        base=side("base"),
    )


def collect(repo: str, sha: str, pr: dict, token: str) -> dict:
    """Read the runs, latest-attempt jobs and label events of one pull request head."""
    runs = api(
        f"repos/{repo}/actions/runs?head_sha={sha}&event=pull_request&per_page=100",
        token,
    )["workflow_runs"]
    keys = (
        "id",
        "name",
        "path",
        "event",
        "head_sha",
        "status",
        "conclusion",
        "run_number",
        "run_attempt",
        "html_url",
        "created_at",
    )
    snapshot = {
        "pull_request": slim_pr(pr),
        "runs": [
            dict(
                _pick(r, *keys),
                head_repository=_pick(r.get("head_repository") or {}, "full_name"),
            )
            for r in runs
        ],
        "jobs": {},
        "label_events": [
            _pick(e, "event", "created_at")
            | {
                "label": e["label"]["name"],
                "actor": (e.get("actor") or {}).get("login"),
            }
            for e in api(
                f"repos/{repo}/issues/{pr['number']}/events?per_page=100", token
            )
            if e["event"] in ("labeled", "unlabeled")
        ],
    }
    for run in latest_runs(
        snapshot, {workflow_of(r) for r in snapshot["runs"]}
    ).values():
        jobs = api(
            f"repos/{repo}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100",
            token,
        )["jobs"]
        snapshot["jobs"][str(run["id"])] = [
            _pick(j, "name", "status", "conclusion", "html_url") for j in jobs
        ]
    return snapshot


def find_pull_request(repo: str, head_repo: str, branch: str, token: str) -> List[dict]:
    head = urllib.parse.quote(f"{head_repo.split('/')[0]}:{branch}", safe="")
    pulls = api(f"repos/{repo}/pulls?state=open&head={head}&per_page=100", token)
    return [
        p for p in pulls if (p["head"].get("repo") or {}).get("full_name") == head_repo
    ]


def compute_plan(pr: dict, git_dir: Path, dispatcher_source: bool = False) -> dict:
    """The plan from the default branch's planner, on the pull request's complete diff."""
    ctx = pc.Context()
    # A label starts no path-filtered workflow: ci:full must not expect their runs.
    labels = [x for x in pr.get("labels") or [] if x["name"] != pc.FORCE_FULL_LABEL]
    pr = dict(pr, labels=labels)
    try:
        ctx = pc.context_from_event({"action": "gate", "pull_request": pr})
        # Plumbing only: nothing from the pull request runs here.
        subprocess.run(
            [
                "git",
                "-C",
                str(git_dir),
                "fetch",
                "--no-tags",
                "--quiet",
                "origin",
                f"+refs/pull/{pr['number']}/head:refs/gate/head",
            ],
            check=False,
        )
        try:
            merge_base, changes = pc.read_diff(git_dir, ctx)
            reasons: List[str] = []
        except pc.PlanError as error:
            merge_base, changes, reasons = None, None, [str(error)]
        result = pc.plan(ctx, changes, reasons, merge_base=merge_base)
    except Exception as error:  # Fail closed: any failure plans the full suite.
        result = pc.plan(ctx, None, [f"planner error: {error}"])
    if dispatcher_source:
        for check in result["checks"]:
            if check["id"] in DISPATCHER_CHECKS and check["decision"] == "run":
                check.update(
                    decision="inapplicable",
                    reason="GGSHIELD_CI_DISPATCHER is source: jobs compile in place",
                )
    return result


def changed_at(git_dir: Path, path: str) -> Optional[str]:
    """When `path` last changed on the checked out branch: a merge carries the merge time."""
    out = subprocess.run(
        ["git", "-C", str(git_dir), "log", "-1", "--first-parent", "--format=%cI"]
        + ["HEAD", "--", path],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not out:
        return None
    when = datetime.fromisoformat(out).astimezone(timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def post_status(
    repo: str, sha: str, state: str, description: str, url: Optional[str], token: str
) -> None:
    body = {"state": state, "context": CONTEXT, "description": description}
    if url:
        body["target_url"] = url
    api(f"repos/{repo}/statuses/{sha}", token, method="POST", body=body)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--repo", required=True, help="owner/name of the base repository"
    )
    parser.add_argument("--sha", required=True, help="pull request head to evaluate")
    parser.add_argument("--head-repo", help="owner/name of the head repository")
    parser.add_argument("--head-branch", help="head branch, to find the pull request")
    parser.add_argument(
        "--pr",
        type=int,
        help="replay --sha as a head of this pull request, in any state",
    )
    parser.add_argument("--git-dir", type=Path, default=Path("."))
    parser.add_argument("--snapshot", type=Path, help="evaluate this recorded snapshot")
    parser.add_argument(
        "--plan", type=Path, help="use this plan instead of computing it"
    )
    parser.add_argument("--record", type=Path, help="write the snapshot and plan here")
    parser.add_argument("--summary", type=Path, help="append the Markdown summary here")
    parser.add_argument("--post-status", action="store_true")
    parser.add_argument("--target-url", help="link of the commit status")
    args = parser.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN", "")

    def report(state: str, description: str, summary: str) -> int:
        if args.summary:
            with args.summary.open("a", encoding="utf-8") as stream:
                stream.write(summary)
        else:
            sys.stdout.write(summary)
        if args.post_status:
            post_status(args.repo, args.sha, state, description, args.target_url, token)
        return 0

    if args.snapshot:
        recorded = json.loads(args.snapshot.read_text(encoding="utf-8"))
        targets = [(recorded["snapshot"], recorded.get("plan"))]
    elif args.pr:
        pr = api(f"repos/{args.repo}/pulls/{args.pr}", token)
        pr["head"]["sha"] = args.sha
        targets = [(collect(args.repo, args.sha, pr, token), None)]
    else:
        branch_pulls = find_pull_request(
            args.repo, args.head_repo, args.head_branch, token
        )
        pulls = [p for p in branch_pulls if p["head"]["sha"] == args.sha]
        if not branch_pulls:
            sys.stdout.write("No open pull request has this head: nothing to post.\n")
            return 0
        if not pulls:
            head = branch_pulls[0]["head"]["sha"][:9]
            text = f"Superseded: the pull request head is now {head}"
            return report("failure", text, f"## {CONTEXT}: failure\n\n{text}.\n")
        if args.post_status:
            # From here a crash leaves the head pending, never an earlier success.
            post_status(
                args.repo, args.sha, "pending", "Evaluating", args.target_url, token
            )
        targets = [(collect(args.repo, args.sha, p, token), None) for p in pulls]

    # Pull requests sharing this head share its status: the worst state wins.
    evaluations = []
    for snapshot, plan in targets:
        if args.plan:
            plan = json.loads(args.plan.read_text(encoding="utf-8"))
        if plan is None:
            plan = compute_plan(
                snapshot["pull_request"],
                args.git_dir,
                os.environ.get("GGSHIELD_CI_DISPATCHER") == "source",
            )
            plan["workflows_changed_at"] = {
                w: changed_at(args.git_dir, f".github/workflows/{w}")
                for w in sorted({c["workflow"] for c in plan["checks"]})
            }
        evaluations.append((evaluate(plan, snapshot), snapshot, plan))
    rank = {"failure": 0, "pending": 1, "success": 2}
    worst, snapshot, plan = min(evaluations, key=lambda e: rank[e[0]["state"]])
    if args.record:
        args.record.write_text(
            json.dumps({"snapshot": snapshot, "plan": plan}, indent=1) + "\n",
            encoding="utf-8",
        )
    description = describe(worst)
    if len(evaluations) > 1:
        description = f"PR #{worst['pr']}: {description}"[:140]
    summary = "".join(render_summary(r, p) for r, _, p in evaluations)
    return report(worst["state"], description, summary)


if __name__ == "__main__":
    sys.exit(main())
