import itertools
import json
import re
import subprocess
from pathlib import Path

import plan_checks as pc
import pytest
import yaml
from plan_checks import Change, Context


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
ALL_IDS = [c.id for c in pc.CHECKS]
SECRET_JOBS = {
    "ci/functest_api",
    "ci/test_github_secret_scan_action",
    "perfbench/benchmark",
}
ALWAYS = {c.id for c in pc.CHECKS if c.always}
BUILD = {i for i in ALL_IDS if i.startswith("ci/build/")}
CONTRACT = {i for i in BUILD if i.endswith("/py3.13")}
RUST = {i for i in ALL_IDS if i.startswith("rust/")}
WHEELS = {i for i in ALL_IDS if i.startswith("wheels/")}
BATS = {i for i in ALL_IDS if i.startswith("install-scripts/")}
SMOKE = {i for i in ALL_IDS if "smoke_test" in i}
PACKAGES = {i for i in ALL_IDS if i.startswith("packages/")}
PERFBENCH = {"perfbench/benchmark"}
PACKAGE_BUILDS = {
    i
    for i in ALL_IDS
    if "/build_os_packages/build_" in i and not i.endswith("build_sdist")
}


def same_repo(**kwargs):
    kwargs.setdefault("trust", "same-repo")
    return Context(**kwargs)


def run_plan(changes, **ctx_args):
    ctx = same_repo(**ctx_args)
    if changes is not None:
        changes = [c if isinstance(c, Change) else Change("M", c) for c in changes]
    return pc.plan(ctx, changes)


def by_decision(result):
    out = {"run": set(), "reuse": set(), "inapplicable": set(), "candidate": set()}
    for e in result["checks"]:
        out["candidate" if e["candidate_saving"] else e["decision"]].add(e["id"])
    return out


NOT_PY = RUST | WHEELS | BATS
# (name, changed paths, checks that must run, candidate savings, checks whose workflow does not start)
NARROW_CASES = [
    (
        "docs",
        ["doc/dev/x.md", "README.md", "changelog.d/x.md"],
        ALWAYS | PACKAGE_BUILDS,
        BUILD | SMOKE,
        NOT_PY,
    ),
    (
        "python",
        ["ggshield/cmd/auth/login.py"],
        ALWAYS | BUILD | PACKAGE_BUILDS | SMOKE,
        set(),
        NOT_PY,
    ),
    (
        "rust",
        ["rust/src/main.rs"],
        ALWAYS | BUILD | RUST | WHEELS | PACKAGE_BUILDS | SMOKE,
        set(),
        BATS,
    ),
    (
        "rust tests",
        ["rust/tests/equivalence.py"],
        ALWAYS | BUILD | RUST | WHEELS | SMOKE,
        set(),
        BATS,
    ),
    # packages.yml runs only on what can change a package or its functional tests.
    (
        "unit tests",
        ["tests/unit/core/test_x.py"],
        ALWAYS - PACKAGES | BUILD,
        set(),
        NOT_PY | PACKAGES,
    ),
    (
        "functional tests",
        ["tests/functional/secret/test_x.py"],
        ALWAYS | BUILD,
        SMOKE,
        NOT_PY,
    ),
    (
        "contract fixtures",
        ["tests/contract/config_get/basic/expected/stdout"],
        ALWAYS - PACKAGES | CONTRACT,
        BUILD - CONTRACT,
        NOT_PY | PACKAGES,
    ),
    (
        "install scripts",
        ["scripts/install/install.sh"],
        ALWAYS - PACKAGES | BATS,
        BUILD,
        RUST | WHEELS | PACKAGES,
    ),
    (
        "JSON schemas",
        ["doc/schemas/secret.json"],
        ALWAYS | BUILD,
        SMOKE,
        NOT_PY,
    ),
    # packages.yml and perfbench.yml ignore .pre-commit-config.yaml.
    (
        "lint config",
        [".pre-commit-config.yaml"],
        ALWAYS - PACKAGES - PERFBENCH,
        BUILD,
        NOT_PY | PACKAGES | PERFBENCH,
    ),
    (
        "mixed",
        [
            "doc/a.md",
            "scripts/install/a.sh",
            "tests/contract/x/expected/stdout",
            "ggshield/core/x.py",
        ],
        ALWAYS | BUILD | BATS | SMOKE,
        set(),
        RUST | WHEELS,
    ),
    (
        "deleted unit test",
        [Change("D", "tests/unit/test_gone.py")],
        ALWAYS - PACKAGES | BUILD,
        set(),
        NOT_PY | PACKAGES,
    ),
]


@pytest.mark.parametrize(
    "name, paths, must_run, candidates, not_triggered",
    NARROW_CASES,
    ids=[c[0] for c in NARROW_CASES],
)
def test_narrow_plans(name, paths, must_run, candidates, not_triggered):
    result = run_plan(paths)
    got = by_decision(result)
    assert result["mode"] == "narrow"
    assert must_run <= got["run"]
    assert candidates == got["candidate"]
    assert not_triggered == got["inapplicable"]
    assert got["run"] | got["candidate"] | got["inapplicable"] == set(ALL_IDS)


FULL_CASES = [
    ("Cargo.lock", ["rust/Cargo.lock"], BATS),
    ("uv.lock", ["uv.lock"], NOT_PY),
    ("version", ["ggshield/__init__.py"], WHEELS | BATS),
    ("workflow", [".github/workflows/ci.yml"], NOT_PY | PACKAGES),
    ("packages workflow", [".github/workflows/build_release_assets.yml"], NOT_PY),
    ("packages action", [".github/actions/build-os-packages/action.yml"], NOT_PY),
    ("planner", ["scripts/ci/plan_checks.py"], NOT_PY | PACKAGES),
    ("toolchain", ["rust/rust-toolchain.toml"], BATS),
    ("shared fixture", ["tests/conftest.py"], NOT_PY),
    ("build script", ["scripts/build-os-packages/build-os-packages"], NOT_PY),
    ("wheel smoke test", ["scripts/smoke-test-wheel"], RUST | BATS | PACKAGES),
    ("sbom script", ["scripts/sbom/generate_sbom.py"], NOT_PY),
    ("unknown file", ["something-new.txt"], NOT_PY | PACKAGES),
    # Unclassified, and shipped in the Linux packages.
    ("license", ["LICENSE"], NOT_PY),
    ("sdist file list", [".gitignore"], NOT_PY),
    ("functional tests config", [".gitguardian.yaml"], NOT_PY),
    ("docs plus dependency", ["doc/a.md", "pyproject.toml"], RUST | BATS),
    (
        "rename out of a sensitive path",
        [Change("R", "doc/ci.md", ".github/workflows/rust.yml")],
        WHEELS | BATS | PACKAGES,
    ),
    ("deleted lock file", [Change("D", "rust/Cargo.lock")], BATS),
]


@pytest.mark.parametrize(
    "name, paths, not_triggered", FULL_CASES, ids=[c[0] for c in FULL_CASES]
)
def test_full_plans(name, paths, not_triggered):
    result = run_plan(paths)
    got = by_decision(result)
    assert result["mode"] == "full"
    assert got["inapplicable"] == not_triggered
    assert got["run"] == set(ALL_IDS) - not_triggered


def test_path_filters_assume_a_start_past_the_filter_limit():
    paths = [f"doc/dev/{i}.md" for i in range(pc.MAX_FILTERED_FILES + 1)]
    assert by_decision(run_plan(paths))["inapplicable"] == set()
    assert (
        by_decision(run_plan(paths[:3]))["inapplicable"]
        == NOT_PY | PACKAGES | PERFBENCH
    )


def test_unknown_diff_is_full():
    result = pc.plan(same_repo(), None, ["base commit unavailable"])
    assert result["mode"] == "full" and result["full_reasons"] == [
        "base commit unavailable"
    ]
    assert by_decision(result)["run"] == set(ALL_IDS)


def fork_skipped(result):
    return {e["id"] for e in result["checks"] if e["reason"].startswith("fork PR")}


def test_fork_skips_only_secret_jobs():
    result = run_plan(["ggshield/core/x.py"], trust="fork")
    got = by_decision(result)
    assert fork_skipped(result) == SECRET_JOBS
    assert "ci/lint" in got["run"] and "ci/ai_hook_equivalence" in got["run"]


def test_unknown_trust_runs_everything():
    paths = ["rust/Cargo.lock", "scripts/install/x.sh"]
    assert by_decision(run_plan(paths, trust="unknown"))["run"] == set(ALL_IDS)


def test_draft_then_ready():
    draft = by_decision(run_plan(["ggshield/core/x.py"], draft=True))
    assert draft["run"] == {"changelog-check/check-changelog"}
    assert draft["candidate"] == set()
    ready = by_decision(
        run_plan(["ggshield/core/x.py"], draft=False, action="ready_for_review")
    )
    assert BUILD | ALWAYS <= ready["run"]


@pytest.mark.parametrize("trigger", ["label", "flag"])
def test_force_full_only_adds_checks(trigger):
    labels = {pc.FORCE_FULL_LABEL} if trigger == "label" else set()
    ctx = Context(trust="fork", labels=labels)
    result = pc.plan(ctx, [Change("M", "doc/a.md")], force_full=trigger == "flag")
    got = by_decision(result)
    assert result["mode"] == "full"
    assert got["inapplicable"] == SECRET_JOBS
    assert got["run"] == set(ALL_IDS) - SECRET_JOBS


def evidence_for(ids, digest="d1", **overrides):
    proof = {
        "run_id": 42,
        "conclusion": "success",
        "trusted": True,
        "policy_version": pc.POLICY_VERSION,
    }
    return {i: {**proof, "input_digest": digest, **overrides} for i in ids}


@pytest.mark.parametrize(
    "overrides, reason",
    [
        ({}, None),
        ({"input_digest": "old"}, "stale"),
        ({"conclusion": "failure"}, "not a success"),
        ({"trusted": False}, "trusted"),
        ({"policy_version": pc.POLICY_VERSION - 1}, "predates"),
    ],
)
def test_evidence(overrides, reason):
    ids = SMOKE | {"ci/lint"}
    result = pc.plan(
        same_repo(),
        [Change("M", "tests/functional/test_x.py")],
        evidence=evidence_for(ids, **overrides),
        digest_of=lambda check: "d1",
    )
    entries = {e["id"]: e for e in result["checks"]}
    assert (
        entries["ci/lint"]["decision"] == "run"
        and "always" in entries["ci/lint"]["reason"]
    )
    for check_id in SMOKE:
        entry = entries[check_id]
        if reason is None:
            assert entry["decision"] == "reuse"
            assert entry["evidence"] == {"run_id": 42, "input_digest": "d1"}
        else:
            assert entry["decision"] == "run" and entry["candidate_saving"]
            assert reason in entry["reason"]


def test_reused_dependency_runs_when_its_dependent_runs():
    builds = sorted(
        i for i in PACKAGE_BUILDS if "/build_os_packages/build_os_packages/" in i
    )
    result = pc.plan(
        same_repo(),
        [Change("M", "README.md")],
        evidence=evidence_for(builds),
        digest_of=lambda c: "d1",
    )
    entries = {e["id"]: e for e in result["checks"]}
    for check_id in builds:
        assert entries[check_id]["decision"] == "run"
        assert entries[check_id]["reason"].startswith("needed by ")
        assert not entries[check_id]["candidate_saving"]


def test_savings_report_runner_minutes():
    durations = {i: 10.0 for i in SMOKE}
    result = pc.plan(
        same_repo(), [Change("M", "tests/functional/a.py")], durations=durations
    )
    candidates = by_decision(result)["candidate"]
    assert result["savings"] == {
        "checks": len(candidates),
        "runner_minutes": 10.0 * len(SMOKE),
        "unmeasured_checks": len(candidates - SMOKE),
    }


def test_replay_pr_1793():
    fixture = json.loads(
        (Path(__file__).parent / "fixtures" / "pr1793.json").read_text()
    )
    pr = fixture["pull_request"]
    ctx = Context(
        base=pr["baseRefOid"],
        head=pr["headRefOid"],
        number=pr["number"],
        draft=pr["isDraft"],
        trust="fork" if pr["isCrossRepository"] else "same-repo",
    )
    result = pc.plan(ctx, pc.parse_name_status(fixture["name_status_z"]))
    run = by_decision(result)["run"]
    assert result["files"] == [
        {
            "status": "M",
            "path": "rust/tests/equivalence.py",
            "rule": "Rust source and tests",
        }
    ]
    assert {
        "ci/ai_hook_equivalence",
        "packages/build_os_packages/build_sdist",
    } | RUST | WHEELS | BUILD <= run


def test_parse_name_status_keeps_both_rename_paths():
    raw = "R087\0old name.py\0new\nname.py\0D\0gone.txt\0C100\0a\0b\0T\0link\0"
    changes = pc.parse_name_status(raw)
    assert [c.paths() for c in changes] == [
        ["old name.py", "new\nname.py"],
        ["gone.txt"],
        ["a", "b"],
        ["link"],
    ]
    with pytest.raises(pc.PlanError):
        pc.parse_name_status("X\0weird\0")


# Git-backed tests


def git(repo, *args):
    cmd = [
        "git",
        "-C",
        str(repo),
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.invalid",
        # Keep the developer's signing and hooks out of the throwaway repositories.
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.hooksPath=/dev/null",
        *args,
    ]
    return subprocess.run(
        cmd, check=True, capture_output=True, text=True
    ).stdout.strip()


def write(repo, files):
    for name, content in files.items():
        path = repo / name
        if content is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "c")
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    base = write(
        tmp_path,
        {
            "ggshield/core/a.py": "a = 1\n" * 50,
            "doc/a.md": "doc\n",
            "tests/unit/test_a.py": "x\n",
        },
    )
    return tmp_path, base


def test_git_diff_with_spaces_renames_and_deletions(repo):
    path, base = repo
    head = write(
        path,
        {
            "doc/my file.md": "new\n",
            "tests/unit/test_a.py": None,
            "ggshield/core/a.py": None,
            "doc/b c.py": "a = 1\n" * 50,
        },
    )
    merge_base, changes = pc.read_diff(path, Context(base=base, head=head))
    assert merge_base == base
    assert sorted(p for c in changes for p in c.paths()) == [
        "doc/b c.py",
        "doc/my file.md",
        "ggshield/core/a.py",
        "tests/unit/test_a.py",
    ]
    result = pc.plan(same_repo(base=base, head=head), changes)
    # The rename leaves ggshield/: Python checks still run.
    assert BUILD <= by_decision(result)["run"]


def test_git_diff_over_300_files(repo):
    path, base = repo
    head = write(path, {f"tests/unit/test_{i}.py": f"{i}\n" for i in range(350)})
    _, changes = pc.read_diff(path, Context(base=base, head=head))
    assert len(changes) == 350


@pytest.mark.parametrize("missing", ["base", "head"])
def test_unavailable_commit_is_an_error(repo, missing):
    path, base = repo
    ctx = Context(base=base, head=base)
    setattr(ctx, missing, "0" * 40)
    with pytest.raises(pc.PlanError):
        pc.read_diff(path, ctx)


def test_merge_commit_must_join_base_and_head(repo):
    path, base = repo
    head = write(path, {"doc/b.md": "b\n"})
    with pytest.raises(pc.PlanError, match="tested merge"):
        pc.read_diff(path, Context(base=base, head=head, merge=head))


def test_abbreviated_sha_is_rejected(repo):
    path, base = repo
    with pytest.raises(pc.PlanError, match="full commit SHA"):
        pc.read_diff(path, Context(base=base[:12], head=base))


def test_input_digest_follows_inputs_only(repo):
    path, base = repo
    by_id = {c.id: c for c in pc.CHECKS}
    rust, build = by_id["rust/rust/macos-26"], by_id["ci/build/ubuntu-22.04/py3.9"]
    docs = write(path, {"doc/a.md": "changed\n"})
    code = write(path, {"ggshield/core/a.py": "b = 2\n"})
    assert pc.input_digest(path, base, rust) == pc.input_digest(path, code, rust)
    assert pc.input_digest(path, base, build) == pc.input_digest(path, docs, build)
    assert pc.input_digest(path, docs, build) != pc.input_digest(path, code, build)


def test_input_digest_covers_json_schemas(repo):
    path, base = repo
    build = next(c for c in pc.CHECKS if c.id == "ci/build/ubuntu-22.04/py3.9")
    schema = write(path, {"doc/schemas/secret.json": "{}\n"})
    assert pc.input_digest(path, base, build) != pc.input_digest(path, schema, build)


def event_file(tmp_path, base_sha, head_sha, **pr):
    repo = {"full_name": "GitGuardian/ggshield", "fork": False}
    event = {
        "action": "synchronize",
        "pull_request": {
            "number": 7,
            "draft": False,
            "labels": [],
            "base": {"sha": base_sha, "repo": repo},
            "head": {"sha": head_sha, "repo": repo},
            **pr,
        },
    }
    path = tmp_path / "event.json"
    path.write_text(json.dumps(event))
    return path


def test_cli_writes_plan_and_summary(repo, tmp_path):
    path, base = repo
    git(path, "checkout", "-q", "-b", "topic")
    head = write(path, {"doc/a.md": "changed\n"})
    git(path, "checkout", "-q", "main")
    git(path, "merge", "-q", "--no-ff", "-m", "merge", "topic")
    merge = git(path, "rev-parse", "HEAD")
    out, summary = tmp_path / "plan.json", tmp_path / "summary.md"
    args = [
        "--event",
        str(event_file(tmp_path, base, head)),
        "--repo",
        str(path),
        "--merge-sha",
        merge,
    ]
    assert pc.main(args + ["--output", str(out), "--summary", str(summary)]) == 0
    result = json.loads(out.read_text())
    assert (result["mode"], result["tested_merge"], result["merge_base"]) == (
        "narrow",
        merge,
        base,
    )
    assert "**Mode: narrow**" in summary.read_text()


def test_cli_fails_closed_on_bad_event(tmp_path, capsys):
    bad = tmp_path / "event.json"
    bad.write_text("{}")
    out = tmp_path / "plan.json"
    assert pc.main(["--event", str(bad), "--output", str(out)]) == 0
    result = json.loads(out.read_text())
    assert result["mode"] == "full" and result["trust"] == "unknown"
    assert result["full_reasons"][0].startswith("planner error")
    assert all(e["decision"] == "run" for e in result["checks"])


def test_cli_fork_event(repo, tmp_path):
    path, base = repo
    head = write(path, {"ggshield/core/a.py": "b = 2\n"})
    fork = {"full_name": "someone/ggshield", "fork": True}
    event = event_file(tmp_path, base, head, head={"sha": head, "repo": fork})
    out = tmp_path / "plan.json"
    pc.main(["--event", str(event), "--repo", str(path), "--output", str(out)])
    result = json.loads(out.read_text())
    assert result["trust"] == "fork"
    assert fork_skipped(result) == SECRET_JOBS


def test_cli_reuse_evidence_must_match_the_tested_merge(repo, tmp_path):
    path, base = repo
    git(path, "checkout", "-q", "-b", "topic")
    head = write(path, {"doc/a.md": "changed\n"})
    git(path, "checkout", "-q", "main")
    # The base branch moves after the pull request branched off.
    tip = write(path, {"ggshield/core/a.py": "c = 3\n"})
    git(path, "merge", "-q", "--no-ff", "-m", "merge", "topic")
    merge = git(path, "rev-parse", "HEAD")
    check = next(c for c in pc.CHECKS if c.id == "ci/build/ubuntu-22.04/py3.9")
    event = event_file(tmp_path, tip, head)

    def decision(digest_rev):
        proof = {
            "run_id": 1,
            "conclusion": "success",
            "trusted": True,
            "policy_version": pc.POLICY_VERSION,
            "input_digest": pc.input_digest(path, digest_rev, check),
        }
        evidence, out = tmp_path / "evidence.json", tmp_path / "plan.json"
        evidence.write_text(json.dumps({check.id: proof}))
        args = ["--event", str(event), "--repo", str(path), "--merge-sha", merge]
        pc.main(args + ["--evidence", str(evidence), "--output", str(out)])
        return next(
            e for e in json.loads(out.read_text())["checks"] if e["id"] == check.id
        )

    assert decision(head)["decision"] == "run"
    assert decision(merge)["decision"] == "reuse"


def test_summary_escapes_file_names():
    result = run_plan(
        ["doc/a|b.md", "x\n## Approved [link](https://example.invalid)`<b>`.txt"]
    )
    summary = pc.render_summary(result)
    assert "\n## Approved" not in summary
    assert "\\[link]" in summary and "<b>" not in summary
    for line in summary.splitlines():
        if line.startswith("| `"):
            assert len(re.findall(r"(?<!\\)\|", line)) == 4, line


# Inventory: the planner's checks must match the workflows exactly.

# A cell that names itself (wheel, tag, case) uses that name; others list their axes.
NAME_KEYS = ("wheel", "tag", "case")
AXIS_KEYS = ("os", "python-version", "runner", "image")
# Jobs that share another job's check names, split so each waits for its own OS.
JOB_ALIASES = {"build_macos": "build", "build_windows": "build"}
NOT_ON_PULL_REQUESTS = (
    "github.event_name != 'pull_request'",
    "github.ref == 'refs/heads/main'",
    "github.event_name == 'workflow_run'",
)
REPORT_ONLY = {"ci-plan/plan"}


def matrix_cells(job):
    matrix = job.get("strategy", {}).get("matrix")
    if not matrix:
        return [{}]
    if set(matrix) == {"include"}:
        return matrix["include"]
    axes = {
        # ci.yml picks the pull request Python versions with fromJSON('[...]').
        k: json.loads(_pr_excludes(v)) if isinstance(v, str) else v
        for k, v in matrix.items()
        if k not in ("include", "exclude")
    }
    cells = [dict(zip(axes, values)) for values in itertools.product(*axes.values())]
    exclude = matrix.get("exclude", [])
    if isinstance(exclude, str):
        # ci.yml computes its pull request exclusions with fromJSON('[...]').
        exclude = json.loads(_pr_excludes(exclude))
    assert "include" not in matrix, "update matrix_cells for mixed matrices"
    return [
        c
        for c in cells
        if not any(all(c.get(k) == v for k, v in e.items()) for e in exclude)
    ]


def _pr_excludes(expression):
    match = re.search(r"fromJSON\('(\[.*?\])'\)", expression, re.S)
    assert match, expression
    return match.group(1)


def cell_label(cell):
    names = [str(cell[k]) for k in NAME_KEYS if k in cell]
    return names or [
        f"py{cell[k]}" if k == "python-version" else str(cell[k])
        for k in AXIS_KEYS
        if k in cell
    ]


def expand(workflow, prefix, condition, inherited_needs=()):
    inherited_needs = list(inherited_needs)
    jobs = yaml.safe_load((WORKFLOWS / workflow).read_text())["jobs"]
    for job_id, job in jobs.items():
        cond = f"{condition} {job.get('if', '')}"
        needs = job.get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        # Jobs of a called workflow wait for the needs of the calling job.
        need_ids = inherited_needs + [
            i for n in needs for i, _, _ in expand_one(jobs, n, prefix, condition)
        ]
        if "uses" in job:
            called = job["uses"].removeprefix("./.github/workflows/")
            yield from expand(called, prefix + [job_id], cond, need_ids)
        else:
            yield from expand_one(jobs, job_id, prefix, cond, need_ids)


def expand_one(jobs, job_id, prefix, cond, need_ids=()):
    for cell in matrix_cells(jobs[job_id]):
        check_id = "/".join(
            prefix + [JOB_ALIASES.get(job_id, job_id)] + cell_label(cell)
        )
        yield check_id, cond, list(need_ids)


def pull_request_jobs():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        triggers = yaml.safe_load(path.read_text()).get(True, {})
        if "pull_request" in triggers:
            for check_id, cond, needs in expand(path.name, [path.stem], ""):
                yield path.name, check_id, cond, needs


def test_inventory_matches_workflows():
    found = {
        check_id: (wf, cond, needs) for wf, check_id, cond, needs in pull_request_jobs()
    }
    by_id = {c.id: c for c in pc.CHECKS}
    assert len(by_id) == len(pc.CHECKS), "duplicate check IDs"
    assert set(found) == set(by_id) | set(
        pc.EXCLUDED
    ), "classify new or removed jobs in plan_checks.py"
    for check_id, (workflow, cond, needs) in found.items():
        # always() and !cancelled() let a job run when its needs are skipped.
        runs_after_skips = "always()" in cond or "!cancelled()" in cond
        excluded = (
            check_id in REPORT_ONLY
            or any(marker in cond for marker in NOT_ON_PULL_REQUESTS)
            or (not runs_after_skips and any(n in pc.EXCLUDED for n in needs))
        )
        assert excluded == (check_id in pc.EXCLUDED), check_id
        if excluded:
            continue
        check = by_id[check_id]
        assert check.workflow == workflow, check_id
        assert check.skip_on_draft == ("pull_request.draft != true" in cond), check_id
        assert check.skip_on_fork == ("head.repo.fork" in cond), check_id
        assert sorted(check.needs) == sorted(
            n for n in needs if n not in pc.EXCLUDED
        ), check_id


def test_path_filters_match_workflows():
    found = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        trigger = (
            yaml.safe_load(path.read_text()).get(True, {}).get("pull_request") or {}
        )
        for kind in ("paths", "paths-ignore"):
            if kind in trigger:
                found[path.name] = (kind, tuple(trigger[kind]))
    found.pop("ci-plan.yml", None)
    assert found == pc.TRIGGERS


def test_every_rule_group_reaches_a_check():
    groups = {g for _, _, gs in pc.RULES if gs for g in gs}
    assert groups <= {g for c in pc.CHECKS for g in c.groups}
