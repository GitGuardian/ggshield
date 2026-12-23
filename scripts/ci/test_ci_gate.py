import json
import os
import subprocess
from pathlib import Path

import ci_gate as gate
import plan_checks as pc
import pytest
import yaml
from plan_checks import Context


HEAD = "a" * 40
OLD_HEAD = "b" * 40
REPO = "GitGuardian/ggshield"
FIXTURES = Path(__file__).parent / "fixtures"
WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"


def pull_request(draft=False, fork=False, labels=()):
    head_repo = "someone/ggshield" if fork else REPO
    return {
        "number": 1,
        "draft": draft,
        "labels": [{"name": n} for n in labels],
        "head": {"sha": HEAD, "repo": {"full_name": head_repo, "fork": fork}},
        "base": {"sha": "c" * 40, "repo": {"full_name": REPO, "fork": False}},
    }


def run(workflow, run_id, number=1, status="completed", conclusion="success", **kw):
    return {
        "id": run_id,
        "name": workflow,
        "path": f".github/workflows/{workflow}",
        "event": kw.get("event", "pull_request"),
        "head_sha": kw.get("head", HEAD),
        "head_repository": {"full_name": kw.get("repo", REPO)},
        "status": status,
        "conclusion": conclusion if status == "completed" else None,
        "run_number": number,
        "run_attempt": 1,
        "html_url": f"https://example.invalid/runs/{run_id}",
        "created_at": kw.get("created", "2026-12-17T10:00:00Z"),
    }


def job(name, conclusion="success", status="completed"):
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion if status == "completed" else None,
        "html_url": f"https://example.invalid/job/{name}",
    }


def check(check_id, workflow="ci.yml", decision="run", **kw):
    return dict(id=check_id, workflow=workflow, decision=decision, **kw)


def snapshot(runs, jobs, pr=None, label_events=()):
    return {
        "pull_request": pr or pull_request(),
        "runs": runs,
        "jobs": {str(k): v for k, v in jobs.items()},
        "label_events": list(label_events),
    }


def plan(*checks, head=HEAD):
    return {"head": head, "mode": "full", "policy_version": 3, "checks": list(checks)}


LINT = check("ci/lint")
CHANGELOG = check("changelog-check/check-changelog", "changelog-check.yml")


def lint_only(conclusion="success", status="completed", run_status="completed"):
    return snapshot(
        [run("ci.yml", 10, status=run_status)],
        {10: [job("Lint package", conclusion, status)]},
    )


def results(result):
    return {e["id"]: (e["result"], e["why"]) for e in result["entries"]}


# Decision table


def test_required_run_with_verified_success_passes():
    result = gate.evaluate(plan(LINT), lint_only())
    assert result["state"] == "success"
    assert results(result) == {"ci/lint": ("pass", "passed")}


def test_inapplicable_with_matching_rule_is_permitted_with_reason():
    secret = check(
        "ci/functest_api", decision="inapplicable", reason="fork PR: needs secrets"
    )
    snap = lint_only()
    snap["jobs"]["10"].append(job("Functional tests (API)", "skipped"))
    result = gate.evaluate(plan(LINT, secret), snap)
    assert result["state"] == "success"
    assert results(result)["ci/functest_api"] == ("pass", "fork PR: needs secrets")


def test_inapplicable_job_that_ran_and_failed_fails():
    secret = check("ci/functest_api", decision="inapplicable", reason="fork")
    snap = lint_only()
    snap["jobs"]["10"].append(job("Functional tests (API)", "failure"))
    result = gate.evaluate(plan(LINT, secret), snap)
    assert result["state"] == "failure"
    assert "inapplicable" in results(result)["ci/functest_api"][1]


def test_reuse_with_evidence_is_permitted_with_its_source():
    reused = check(
        "ci/build/ubuntu-22.04/py3.9", decision="reuse", evidence={"run_id": 42}
    )
    result = gate.evaluate(plan(LINT, reused), lint_only())
    assert result["state"] == "success"
    entry = next(e for e in result["entries"] if e["id"] == reused["id"])
    assert entry["run_id"] == 42
    assert "run 42" in gate.render_summary(result)


def test_reuse_without_evidence_fails():
    reused = check("ci/build/ubuntu-22.04/py3.9", decision="reuse")
    result = gate.evaluate(plan(LINT, reused), lint_only())
    assert result["state"] == "failure"


def test_stale_reuse_evidence_makes_the_check_run():
    # The planner turns stale evidence into a run; the gate then needs the job.
    ctx = Context(base="c" * 40, head=HEAD, trust="same-repo")
    evidence = {
        c.id: {
            "conclusion": "success",
            "trusted": True,
            "policy_version": pc.POLICY_VERSION,
            "input_digest": "old",
            "run_id": 7,
        }
        for c in pc.CHECKS
    }
    stale = pc.plan(
        ctx, [pc.Change("M", "doc/x.md")], evidence=evidence, digest_of=lambda c: "new"
    )
    build = next(c for c in stale["checks"] if c["id"] == "ci/build/ubuntu-22.04/py3.9")
    assert build["decision"] == "run"
    result = gate.evaluate(plan(LINT, build), lint_only())
    assert results(result)[build["id"]][0] == "fail"


@pytest.mark.parametrize(
    "conclusion, why",
    [
        ("failure", "job ended failure"),
        ("cancelled", "job ended cancelled"),
        ("timed_out", "job ended timed_out"),
        ("action_required", "job ended action_required"),
        # A need that failed or was skipped leaves this job skipped.
        ("skipped", "unexpected skip"),
    ],
)
def test_never_green_conclusions(conclusion, why):
    result = gate.evaluate(plan(LINT), lint_only(conclusion))
    assert result["state"] == "failure"
    assert results(result)["ci/lint"] == ("fail", why)


def test_running_job_is_pending():
    result = gate.evaluate(
        plan(LINT), lint_only(status="in_progress", run_status="in_progress")
    )
    assert result["state"] == "pending"


def test_missing_job_waits_for_its_run_then_fails():
    pending = snapshot([run("ci.yml", 10, status="in_progress")], {10: []})
    assert gate.evaluate(plan(LINT), pending)["state"] == "pending"
    result = gate.evaluate(plan(LINT), snapshot([run("ci.yml", 10)], {10: []}))
    assert result["state"] == "failure"
    assert results(result)["ci/lint"][1].startswith("missing")


def test_empty_matrix_fails():
    cells = [check(f"ci/build/ubuntu-22.04/py{v}") for v in ("3.9", "3.10")]
    result = gate.evaluate(plan(LINT, *cells), lint_only())
    assert result["state"] == "failure"
    assert {i for i, (r, _) in results(result).items() if r == "fail"} == {
        c["id"] for c in cells
    }


def test_duplicate_evidence_fails():
    snap = lint_only()
    snap["jobs"]["10"].append(job("Lint package"))
    result = gate.evaluate(plan(LINT), snap)
    assert result["state"] == "failure"
    assert results(result)["ci/lint"][1] == "2 jobs claim this check"


def test_missing_workflow_run_fails_once_the_other_runs_end():
    both = plan(LINT, CHANGELOG)
    running = snapshot([run("ci.yml", 10, status="in_progress")], {10: []})
    assert gate.evaluate(both, running)["state"] == "pending"
    result = gate.evaluate(both, lint_only())
    assert results(result)[CHANGELOG["id"]] == (
        "fail",
        "no changelog-check.yml run for this head",
    )


@pytest.mark.parametrize(
    "bad",
    [
        {"head": HEAD},
        {"head": HEAD, "checks": "all"},
        plan(LINT, head=OLD_HEAD),
        plan(LINT, LINT),
        plan({"decision": "run", "workflow": "ci.yml"}),
        plan({"id": "ci/lint", "decision": "run"}),
        plan(check("ci/lint", decision="maybe")),
        plan(check("ci/unknown_job")),
    ],
)
def test_malformed_plan_fails(bad):
    assert gate.evaluate(bad, lint_only())["state"] == "failure"


# Runs, attempts and heads


def test_cancelled_upstream_fails():
    snap = snapshot(
        [run("ci.yml", 10, conclusion="cancelled")],
        {
            10: [
                job("Lint package", "cancelled"),
                job("Build and Test (ubuntu-22.04, 3.9)", "skipped"),
            ]
        },
    )
    result = gate.evaluate(plan(LINT, check("ci/build/ubuntu-22.04/py3.9")), snap)
    assert result["state"] == "failure"
    assert set(r for r, _ in results(result).values()) == {"fail"}


@pytest.mark.parametrize(
    "old, new, state",
    [("success", "failure", "failure"), ("failure", "success", "success")],
)
def test_only_the_latest_run_counts(old, new, state):
    snap = snapshot(
        [run("ci.yml", 10, number=1), run("ci.yml", 11, number=2)],
        {10: [job("Lint package", old)], 11: [job("Lint package", new)]},
    )
    assert gate.evaluate(plan(LINT), snap)["state"] == state


def test_superseding_run_in_progress_is_pending():
    # A newer run of the same head (rerun or new event) replaces a finished one.
    snap = snapshot(
        [run("ci.yml", 10, number=1), run("ci.yml", 11, number=2, status="queued")],
        {10: [job("Lint package")], 11: []},
    )
    assert gate.evaluate(plan(LINT), snap)["state"] == "pending"


def same_second_changelog_runs(kept="success", labels=("skip-changelog", "rust")):
    """Head 6add75fc of PR 1857: three label events, the middle run kept."""
    runs = [
        run(
            "changelog-check.yml",
            5841,
            number=5841,
            conclusion="cancelled",
            created="2026-12-22T14:59:16Z",
        ),
        run(
            "changelog-check.yml",
            5842,
            number=5842,
            conclusion=kept,
            created="2026-12-22T14:59:17Z",
        ),
        run(
            "changelog-check.yml",
            5843,
            number=5843,
            conclusion="cancelled",
            created="2026-12-22T14:59:17Z",
        ),
    ]
    events = [
        {
            "event": "labeled",
            "label": "skip-changelog",
            "actor": "someone",
            "created_at": "2026-12-22T14:59:11Z",
        },
        {
            "event": "labeled",
            "label": "rust",
            "actor": "someone",
            "created_at": "2026-12-22T14:59:12Z",
        },
    ]
    return snapshot(
        runs,
        {5841: [], 5842: [job("check-changelog", kept)], 5843: []},
        pr=pull_request(labels=labels),
        label_events=events,
    )


@pytest.mark.parametrize(
    "kept, state", [("success", "success"), ("failure", "failure")]
)
def test_the_run_a_concurrency_group_kept_counts_not_a_newer_cancelled_one(kept, state):
    result = gate.evaluate(plan(CHANGELOG), same_second_changelog_runs(kept))
    assert result["state"] == state
    assert result["runs"]["changelog-check.yml"]["run_number"] == 5842


def test_every_run_cancelled_fails_on_the_newest():
    snap = same_second_changelog_runs("cancelled")
    snap["jobs"]["5842"] = [job("check-changelog", "cancelled")]
    result = gate.evaluate(plan(CHANGELOG), snap)
    assert result["state"] == "failure"
    assert result["runs"]["changelog-check.yml"]["run_number"] == 5843


@pytest.mark.parametrize(
    "status, conclusion, state",
    [("in_progress", None, "pending"), ("completed", "failure", "failure")],
)
def test_rerun_of_the_cancelled_newest_run_counts(status, conclusion, state):
    snap = same_second_changelog_runs()
    rerun = snap["runs"][2]
    rerun.update(status=status, conclusion=conclusion, run_attempt=2)
    snap["jobs"]["5843"] = [job("check-changelog", conclusion, status)]
    result = gate.evaluate(plan(CHANGELOG), snap)
    assert result["state"] == state
    assert result["runs"]["changelog-check.yml"]["run_attempt"] == 2


def test_kept_run_may_have_seen_a_removed_skip_label():
    # Labeled then unlabeled in the same second: the kept run may have seen the label.
    snap = same_second_changelog_runs(labels=("rust",))
    snap["label_events"].append(
        {
            "event": "unlabeled",
            "label": "skip-changelog",
            "actor": "someone",
            "created_at": "2026-12-22T14:59:12Z",
        }
    )
    result = gate.evaluate(plan(CHANGELOG), snap)
    assert result["state"] == "failure"
    entry = [e for e in result["entries"] if e["id"] == "changelog-check.yml"][0]
    assert "run #5843 was cancelled" in entry["why"]
    assert entry["url"] == "https://example.invalid/runs/5843"


def test_kept_run_that_failed_points_to_the_cancelled_run():
    # The kept run may have missed the label that the cancelled newest run saw.
    snap = same_second_changelog_runs("failure")
    result = gate.evaluate(plan(CHANGELOG), snap)
    assert result["state"] == "failure"
    entry = [e for e in result["entries"] if e["id"] == "changelog-check.yml"][0]
    assert entry["url"] == "https://example.invalid/runs/5843"


def test_kept_run_without_skip_label_changes_passes():
    snap = same_second_changelog_runs(labels=("rust",))
    snap["label_events"] = snap["label_events"][1:]
    assert gate.evaluate(plan(CHANGELOG), snap)["state"] == "success"


@pytest.mark.parametrize(
    "labels, state", [(("skip-changelog",), "success"), ((), "failure")]
)
def test_label_change_seen_only_by_the_cancelled_run_does_not_wait(labels, state):
    # No run follows the label change: the cancelled newest run already reacted to it.
    snap = same_second_changelog_runs(labels=labels)
    snap["runs"][1]["created_at"] = "2026-12-22T14:59:10Z"
    assert gate.evaluate(plan(CHANGELOG), snap)["state"] == state


def test_label_change_after_the_cancelled_run_waits():
    snap = same_second_changelog_runs()
    snap["label_events"][0]["created_at"] = "2026-12-22T14:59:18Z"
    result = gate.evaluate(plan(CHANGELOG), snap)
    assert result["state"] == "pending"
    assert "labels changed" in results(result)["changelog-check.yml"][1]


def test_cancelled_newest_run_of_other_workflows_still_fails():
    snap = snapshot(
        [
            run("ci.yml", 10, number=1),
            run("ci.yml", 11, number=2, conclusion="cancelled"),
        ],
        {10: [job("Lint package")], 11: [job("Lint package", "cancelled")]},
    )
    result = gate.evaluate(plan(LINT), snap)
    assert result["state"] == "failure"
    assert result["runs"]["ci.yml"]["run_number"] == 2


@pytest.mark.parametrize(
    "other",
    [
        {"head": OLD_HEAD},
        {"event": "push"},
        {"repo": "someone/ggshield"},
    ],
    ids=["previous head", "push run", "other head repository"],
)
def test_runs_of_other_heads_events_or_repositories_are_ignored(other):
    snap = snapshot([run("ci.yml", 10, **other)], {10: [job("Lint package")]})
    result = gate.evaluate(plan(LINT), snap)
    assert result["state"] == "failure"
    assert results(result)["ci/lint"][1] == "no ci.yml run for this head"


def test_new_commit_waits_for_its_own_runs():
    snap = snapshot(
        [
            run("ci.yml", 10, head=OLD_HEAD),
            run("ci.yml", 11, number=2, status="queued"),
        ],
        {10: [job("Lint package")], 11: []},
    )
    assert gate.evaluate(plan(LINT), snap)["state"] == "pending"


def test_missing_matrix_cell_fails():
    cells = [check(f"ci/build/windows-2022/py{v}") for v in ("3.9", "3.13")]
    snap = snapshot(
        [run("ci.yml", 10)],
        {10: [job("Build and Test (windows-2022, 3.9)")]},
    )
    result = gate.evaluate(plan(*cells), snap)
    assert results(result) == {
        cells[0]["id"]: ("pass", "passed"),
        cells[1]["id"]: ("fail", "missing: the run ended success without this job"),
    }


@pytest.mark.parametrize(
    "conclusion, status, state",
    [
        ("failure", "completed", "failure"),
        ("success", "completed", "success"),
        (None, "in_progress", "pending"),
    ],
)
def test_jobs_outside_the_plan(conclusion, status, state):
    # One failing optional cell fails the gate; passing extra jobs do not matter.
    snap = lint_only()
    snap["jobs"]["10"].append(job("Some new cell (3.14)", conclusion, status))
    result = gate.evaluate(plan(LINT), snap)
    assert result["state"] == state
    assert "Some new cell (3.14)" in result["unplanned"]


# Pull request events


def test_fork_skips_only_secret_jobs():
    ctx = Context(base="c" * 40, head=HEAD, trust="fork")
    fork_plan = pc.plan(ctx, [pc.Change("M", "ggshield/x.py")])
    secret = {
        c["id"]
        for c in fork_plan["checks"]
        if c["decision"] == "inapplicable" and "fork" in c["reason"]
    }
    assert secret == {
        "ci/functest_api",
        "ci/test_github_secret_scan_action",
        "perfbench/benchmark",
    }
    ci_plan = dict(
        fork_plan,
        checks=[
            c
            for c in fork_plan["checks"]
            if c["workflow"] == "ci.yml" and c["id"] in secret | {"ci/lint"}
        ],
    )
    snap = lint_only()
    snap["pull_request"] = pull_request(fork=True)
    snap["runs"][0]["head_repository"]["full_name"] = "someone/ggshield"
    snap["jobs"]["10"] += [
        job("Functional tests (API)", "skipped"),
        job("Test GitHub action for `secret scan`", "skipped"),
    ]
    assert gate.evaluate(ci_plan, snap)["state"] == "success"


def test_draft_never_passes_and_ready_needs_real_runs():
    ctx = Context(base="c" * 40, head=HEAD, trust="same-repo", draft=True)
    draft_plan = pc.plan(ctx, [pc.Change("M", "ggshield/x.py")])
    lint = next(c for c in draft_plan["checks"] if c["id"] == "ci/lint")
    assert lint["decision"] == "inapplicable"
    draft_run = snapshot(
        [run("ci.yml", 10)],
        {10: [job("Lint package", "skipped")]},
        pull_request(draft=True),
    )
    result = gate.evaluate(plan(lint), draft_run)
    assert result["state"] == "pending"
    assert gate.describe(result).startswith("Draft")

    # Marked ready: the draft run's skipped jobs are not evidence.
    ready = dict(draft_run, pull_request=pull_request())
    assert gate.evaluate(plan(LINT), ready)["state"] == "failure"
    ready_runs = snapshot(
        [run("ci.yml", 10), run("ci.yml", 11, number=2)],
        {10: [job("Lint package", "skipped")], 11: [job("Lint package")]},
    )
    assert gate.evaluate(plan(LINT), ready_runs)["state"] == "success"


@pytest.mark.parametrize(
    "action, conclusion", [("labeled", "success"), ("unlabeled", "failure")]
)
def test_skip_changelog_label_changes_wait_for_the_changelog_rerun(action, conclusion):
    label = {
        "event": action,
        "label": "skip-changelog",
        "created_at": "2026-12-17T11:00:00Z",
    }
    first = run(
        "changelog-check.yml",
        20,
        number=1,
        conclusion="failure" if action == "labeled" else "success",
    )
    before = snapshot(
        [first],
        {20: [job("check-changelog", first["conclusion"])]},
        label_events=[label],
    )
    result = gate.evaluate(plan(CHANGELOG), before)
    assert result["state"] == ("failure" if action == "labeled" else "pending")
    assert "labels changed" in results(result)["changelog-check.yml"][1]

    rerun = run(
        "changelog-check.yml",
        21,
        number=2,
        conclusion=conclusion,
        created="2026-12-17T11:00:01Z",
    )
    after = snapshot(
        [first, rerun],
        {
            20: [job("check-changelog", first["conclusion"])],
            21: [job("check-changelog", conclusion)],
        },
        label_events=[label],
    )
    assert gate.evaluate(plan(CHANGELOG), after)["state"] == conclusion


# Recorded pull requests


def recorded(number):
    data = json.loads((FIXTURES / f"gate-pr{number}.json").read_text())
    snap = data["snapshot"]
    pr = snap["pull_request"]
    ctx = pc.context_from_event({"pull_request": pr})
    if "name_status_z" in data:
        changes = pc.parse_name_status(data["name_status_z"])
    else:
        changes = pc.parse_name_status(
            json.loads((FIXTURES / f"pr{number}.json").read_text())["name_status_z"]
        )
    return pc.plan(ctx, changes), snap


def test_pr_1803_fails_on_perfbench_while_the_legacy_required_jobs_pass():
    full_plan, snap = recorded(1803)
    result = gate.evaluate(full_plan, snap)
    failed = {i: why for i, (r, why) in results(result).items() if r == "fail"}
    assert result["state"] == "failure"
    assert failed == {"perfbench/benchmark": "job ended failure"}
    # Every planned check found its real job; only main-only and removed jobs are left over.
    ran = [e for e in result["entries"] if e["decision"] == "run"]
    assert all(e["why"] == "passed" for e in ran if e["id"] != "perfbench/benchmark")
    shards = [
        *(f"AI hook equivalence shard ({n}/3)" for n in range(3)),
        "AI hook equivalence shards result",
        "Build dispatcher for the contract shards (windows-2022)",
        *(f"Contract shard (ubuntu-22.04, {n}/2)" for n in range(2)),
        *(f"Contract shard (windows-2022, {n}/6)" for n in range(6)),
        "Contract shards result",
    ]
    assert sorted(result["unplanned"]) == sorted(
        [
            *shards,
            "Build dispatcher (macos-26)",
            "Build dispatcher (windows-2022)",
            "Push Docker image to Docker Hub and GitHub Packages",
            "Rust (ubuntu-22.04)",
            "build_os_packages / Build packages (macos-15-intel)",
            "from sdist (${{ matrix.case }})",
            "sdist",
        ]
    )


def test_pr_1793_lacks_the_new_jobs_of_this_policy():
    # A green run from before the dispatcher job: its evidence is missing.
    narrow_plan, snap = recorded(1793)
    result = gate.evaluate(narrow_plan, snap)
    failed = {i for i, (r, _) in results(result).items() if r == "fail"}
    assert result["state"] == "failure"
    assert failed == {"ci/build_dispatcher_linux"}


# The workflow changed on main after the runs started

CI_CHANGED = {"ci.yml": "2026-12-18T08:49:10Z"}
HINT = "CI changed on main since this run: update the branch to re-run CI. "


def changed_plan(*checks, changed=CI_CHANGED):
    return dict(plan(*checks), workflows_changed_at=changed)


def test_pr_1793_says_ci_changed_and_must_rerun():
    narrow_plan, snap = recorded(1793)
    result = gate.evaluate(dict(narrow_plan, workflows_changed_at=CI_CHANGED), snap)
    assert result["state"] == "failure"
    assert result["stale"] == ["ci.yml"]
    assert gate.describe(result).startswith(HINT + "1 failed: ")
    summary = gate.render_summary(result)
    assert "`ci.yml` changed on the default branch after its run started" in summary
    # A re-run cannot fix a stale workflow, so the summary does not advise one
    assert "re-run the whole workflow run" not in summary


def test_rerun_advice_stays_for_missing_jobs_outside_stale_workflows():
    snap = snapshot(
        [run("ci.yml", 10), run("changelog-check.yml", 11)], {10: [], 11: []}
    )
    result = gate.evaluate(changed_plan(LINT, CHANGELOG), snap)
    assert result["stale"] == ["ci.yml"]
    assert result["missing"] == ["changelog-check.yml", "ci.yml"]
    assert "- A missing job or run: re-run the whole workflow run." in (
        gate.render_summary(result)
    )


def test_missing_job_without_a_stale_workflow_keeps_the_rerun_advice():
    result = gate.evaluate(plan(LINT), snapshot([run("ci.yml", 10)], {10: []}))
    assert "- A missing job or run: re-run the whole workflow run." in (
        gate.render_summary(result)
    )


@pytest.mark.parametrize(
    "changed",
    [
        # The run started after the workflow changed
        {"ci.yml": "2026-12-17T09:00:00Z"},
        # Only another workflow changed, or none has a history
        {"rust.yml": "2026-12-18T08:49:10Z"},
        {"ci.yml": None},
        {},
    ],
)
def test_missing_job_without_a_later_workflow_change_is_only_missing(changed):
    snap = snapshot([run("ci.yml", 10)], {10: []})
    result = gate.evaluate(changed_plan(LINT, changed=changed), snap)
    assert result["stale"] == []
    assert gate.describe(result) == "1 failed: ci/lint"


@pytest.mark.parametrize(
    "snap, description",
    [
        # A failed job is a failure, whenever its run started
        (lint_only("failure"), "1 failed: ci/lint"),
        # A cancelled run is re-run as it is
        (
            snapshot([run("ci.yml", 10, conclusion="cancelled")], {10: []}),
            "1 failed: ci/lint",
        ),
        # A running run may not list its later jobs yet
        (
            snapshot([run("ci.yml", 10, status="in_progress")], {10: []}),
            "Waiting for 1: ci/lint",
        ),
    ],
)
def test_no_rerun_hint_when_the_run_explains_itself(snap, description):
    result = gate.evaluate(changed_plan(LINT), snap)
    assert result["stale"] == []
    assert gate.describe(result) == description


def test_changed_at_is_the_merge_time_in_utc(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    path = ".github/workflows/ci.yml"

    def git(*args, when=None):
        env = dict(os.environ)
        if when:
            env.update(GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, env=env)

    def commit(name, text, message, when):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
        git("add", ".")
        git("commit", "-q", "-m", message, when=when)

    git("init", "-q", "-b", "main")
    git("config", "user.email", "ci@example.invalid")
    git("config", "user.name", "ci")
    commit("README", "first\n", "first", "2026-12-01T10:00:00+01:00")
    assert gate.changed_at(tmp_path, path) is None
    commit(path, "v1\n", "workflow", "2026-12-17T22:45:00+01:00")
    git("switch", "-q", "-c", "feature")
    commit(path, "v2\n", "change", "2026-12-17T23:00:00+01:00")
    git("switch", "-q", "main")
    git(
        "merge",
        "-q",
        "--no-ff",
        "-m",
        "merge",
        "feature",
        when="2026-12-18T09:49:10+01:00",
    )
    commit("README", "later\n", "other", "2026-12-18T12:00:00+01:00")

    assert gate.changed_at(tmp_path, path) == CI_CHANGED["ci.yml"]


# Names, workflows and output


def test_every_planned_check_has_a_job_name():
    assert [c.id for c in pc.CHECKS if gate.job_name(c.id) is None] == []


def test_truncated_names_match_their_prefix():
    long = (
        "build_os_packages / linux_package_smoke_tests (ubuntu-24.04-arm, " + "x" * 80
    )
    assert gate.name_matches(long[:117] + "...", long)
    assert not gate.name_matches("Lint...", "Lint package")
    packages = "build_os_packages / Build packages (ubuntu-22.04, rockylinux)"
    assert gate.name_matches(
        packages, "build_os_packages / Build packages (ubuntu-22.04, *"
    )
    assert not gate.name_matches(
        packages, "build_os_packages / Build packages (ubuntu-24.04-arm, *"
    )


def test_gate_watches_every_planned_workflow():
    gate_workflow = yaml.safe_load((WORKFLOWS / "ci-gate.yml").read_text())
    watched = set(gate_workflow[True]["workflow_run"]["workflows"])
    names = {
        yaml.safe_load((WORKFLOWS / w).read_text())["name"]
        for w in {c.workflow for c in pc.CHECKS}
    }
    assert watched == names


def test_description_fits_a_commit_status():
    cells = [check(f"ci/build/ubuntu-22.04/py3.{n}") for n in range(30)]
    result = gate.evaluate(plan(*cells), lint_only())
    assert len(gate.describe(result)) <= 140


def test_summary_lists_failures_with_links_and_retry_steps():
    result = gate.evaluate(plan(LINT), lint_only("failure"))
    summary = gate.render_summary(result)
    assert "### Failed (1)" in summary
    assert "[job](https://example.invalid/job/Lint package)" in summary
    assert "### To retry" in summary


def test_cli_replays_a_recorded_snapshot(tmp_path):
    full_plan, snap = recorded(1803)
    recording = tmp_path / "gate.json"
    recording.write_text(json.dumps({"snapshot": snap, "plan": full_plan}))
    summary = tmp_path / "summary.md"
    assert (
        gate.main(
            [
                "--repo",
                REPO,
                "--sha",
                snap["pull_request"]["head"]["sha"],
                "--snapshot",
                str(recording),
                "--summary",
                str(summary),
            ]
        )
        == 0
    )
    assert summary.read_text().startswith("## CI passed: failure")


# Labels, repository switches, large diffs and shared heads


def plan_for(monkeypatch, tmp_path, labels=(), dispatcher_source=False):
    monkeypatch.setattr(
        pc, "read_diff", lambda repo, ctx: ("d" * 40, [pc.Change("M", "ggshield/x.py")])
    )
    return gate.compute_plan(pull_request(labels=labels), tmp_path, dispatcher_source)


def test_ci_full_label_expects_no_path_filtered_runs(monkeypatch, tmp_path):
    result = plan_for(monkeypatch, tmp_path, labels=["ci:full"])
    decisions = {c["id"]: c["decision"] for c in result["checks"]}
    assert decisions["rust/rust/macos-26"] == "inapplicable"
    assert decisions["ci/build/ubuntu-22.04/py3.9"] == "run"


def test_dispatcher_source_variable_permits_the_skipped_dispatchers(
    monkeypatch, tmp_path
):
    result = plan_for(monkeypatch, tmp_path, dispatcher_source=True)
    dispatchers = [c for c in result["checks"] if c["id"] in gate.DISPATCHER_CHECKS]
    assert {c["decision"] for c in dispatchers} == {"inapplicable"}
    snap = snapshot(
        [run("ci.yml", 10)],
        {10: [job("Build dispatcher (ubuntu-22.04)", "skipped"), job("Lint package")]},
    )
    assert gate.evaluate(plan(LINT, *dispatchers), snap)["state"] == "success"
    # Without the variable, the same skip fails.
    normal = [
        c
        for c in plan_for(monkeypatch, tmp_path)["checks"]
        if c["id"] == "ci/build_dispatcher_linux"
    ]
    assert gate.evaluate(plan(LINT, *normal), snap)["state"] == "failure"


@pytest.mark.parametrize(
    "label, actor, state",
    [
        ("skip-changelog", "someone", "pending"),
        ("skip-changelog", "github-actions[bot]", "success"),
        ("size/M", "someone", "success"),
    ],
)
def test_only_label_changes_that_rerun_the_changelog_check_wait(label, actor, state):
    event = {
        "event": "labeled",
        "label": label,
        "actor": actor,
        "created_at": "2026-12-17T11:00:00Z",
    }
    snap = snapshot(
        [run("changelog-check.yml", 20)],
        {20: [job("check-changelog")]},
        label_events=[event],
    )
    assert gate.evaluate(plan(CHANGELOG), snap)["state"] == state


@pytest.mark.parametrize(
    "count, extra, state",
    [
        (pc.MAX_FILTERED_FILES + 1, [], "success"),
        (pc.MAX_FILTERED_FILES + 1, ["rust/src/lib.rs"], "failure"),
        (301, ["rust/src/lib.rs"], "failure"),
        (pc.MAX_FILTERED_FILES, [], "failure"),
    ],
)
def test_missing_path_filtered_run_past_the_filter_limit(count, extra, state):
    rust = check("rust/rust/macos-26", "rust.yml")
    paths = [f"ggshield/m{i}.py" for i in range(count)] + extra
    big = dict(plan(LINT, rust), files=[{"path": p} for p in paths])
    assert gate.evaluate(big, lint_only())["state"] == state


def fake_api(monkeypatch, pulls):
    posted = []
    monkeypatch.setattr(gate, "find_pull_request", lambda *a: pulls)
    monkeypatch.setattr(
        gate, "collect", lambda repo, sha, pr, token: lint_only() | {"pull_request": pr}
    )
    monkeypatch.setattr(
        gate,
        "compute_plan",
        lambda pr, git_dir, source: plan(
            LINT if pr["number"] == 1 else check("ci/lint", "rust.yml")
        ),
    )
    monkeypatch.setattr(
        gate,
        "post_status",
        lambda repo, sha, state, text, url, token: posted.append((state, text)),
    )
    return posted


ARGS = [
    "--repo",
    REPO,
    "--sha",
    HEAD,
    "--head-repo",
    REPO,
    "--head-branch",
    "b",
    "--post-status",
]


def test_head_without_open_pull_request_gets_no_status(monkeypatch, capsys):
    posted = fake_api(monkeypatch, [])
    assert gate.main(ARGS) == 0
    assert posted == []


def test_superseded_head_fails(monkeypatch, capsys):
    pr = pull_request()
    pr["head"]["sha"] = OLD_HEAD
    posted = fake_api(monkeypatch, [pr])
    gate.main(ARGS)
    assert posted == [
        ("failure", f"Superseded: the pull request head is now {OLD_HEAD[:9]}")
    ]


def test_pull_requests_sharing_a_head_post_the_worst_state(monkeypatch, capsys):
    other = pull_request()
    other["number"] = 2
    posted = fake_api(monkeypatch, [pull_request(), other])
    gate.main(ARGS)
    # PR 2 expects a rust.yml run that never came.
    assert posted[0] == ("pending", "Evaluating")
    assert posted[1][0] == "failure" and posted[1][1].startswith("PR #2: ")
    summary = capsys.readouterr().out
    assert "PR #1, head" in summary and "PR #2, head" in summary


def test_evaluation_cancelled_before_its_verdict_leaves_the_head_pending(monkeypatch):
    # A newer gate run cancels this one (cancel-in-progress): the runner interrupts it.
    posted = fake_api(monkeypatch, [pull_request()])

    def cancelled(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(gate, "collect", cancelled)
    with pytest.raises(KeyboardInterrupt):
        gate.main(ARGS)
    assert posted == [("pending", "Evaluating")]


def test_newer_gate_evaluation_cancels_an_older_one_of_the_same_head():
    concurrency = yaml.safe_load((WORKFLOWS / "ci-gate.yml").read_text())["concurrency"]
    assert concurrency["cancel-in-progress"] is True
    assert "head_sha" in concurrency["group"] and "event" in concurrency["group"]
