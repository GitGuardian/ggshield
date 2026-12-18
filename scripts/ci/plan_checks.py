#!/usr/bin/env python3
"""Plan the CI checks a pull request needs, from its complete git diff.

Report only: the plan lists every pull request check with a decision (run,
reuse or inapplicable) and a reason; ci_gate.py computes it again. Anything the
planner cannot prove (missing history, unknown files, bad input, errors) makes
it plan the full suite. Standard library only, so the workflow can run the
copy from the base branch.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple


SCHEMA_VERSION = 1
# Bump on any change to CHECKS or RULES: baseline evidence records it.
POLICY_VERSION = 3
FORCE_FULL_LABEL = "ci:full"

# Rule groups value meaning "plan the full suite".
FULL = None


@dataclass(frozen=True)
class Check:
    id: str
    workflow: str
    # Rule groups whose files are inputs of this check.
    groups: FrozenSet[str] = frozenset()
    # Why the check never takes a path-based shortcut, if it never does.
    always: Optional[str] = None
    skip_on_draft: bool = True
    skip_on_fork: bool = False
    needs: Tuple[str, ...] = ()


def _inventory() -> List[Check]:
    """Every check a pull request can trigger, one per job and matrix cell."""
    checks = [
        Check(
            "ci/lint",
            "ci.yml",
            always="commit history and the ggshield secret scan hooks",
        ),
        Check(
            "ci/functest_api",
            "ci.yml",
            always="the live GitGuardian API",
            skip_on_fork=True,
            needs=("ci/build_dispatcher_linux",),
        ),
        Check(
            "ci/build_dispatcher_linux",
            "ci.yml",
            groups=frozenset({"rust"}),
        ),
        Check(
            "ci/build_dispatcher_windows_shards",
            "ci.yml",
            groups=frozenset({"rust"}),
        ),
        Check(
            "ci/ai_hook_equivalence",
            "ci.yml",
            always="the Rust/Python equivalence check is never skipped",
            needs=("ci/build_dispatcher_linux",),
        ),
        Check(
            "ci/test_github_secret_scan_action",
            "ci.yml",
            always="secret scanning of the PR commits",
            skip_on_fork=True,
        ),
        Check(
            "perfbench/benchmark",
            "perfbench.yml",
            always="timings on shared runners",
            skip_on_fork=True,
        ),
        Check(
            "changelog-check/check-changelog",
            "changelog-check.yml",
            always="PR labels and changelog fragments",
            skip_on_draft=False,
        ),
    ]
    # ci.yml excludes the middle Python versions on macOS and Windows for pull requests.
    for os_name, versions in (
        ("ubuntu-22.04", ("3.9", "3.10", "3.11", "3.12", "3.13")),
        ("macos-26", ("3.9", "3.13")),
        ("windows-2022", ("3.9", "3.13")),
    ):
        for version in versions:
            # Only the 3.13 cells run the contract tests.
            groups = {"build", "contract"} if version == "3.13" else {"build"}
            checks.append(
                Check(
                    f"ci/build/{os_name}/py{version}",
                    "ci.yml",
                    groups=frozenset(groups),
                    # The macOS and Windows dispatchers are built on main only.
                    needs=(
                        ("ci/build_dispatcher_linux",)
                        if os_name.startswith("ubuntu")
                        else ()
                    ),
                )
            )
    # The sharded shadow runs of the contract and equivalence tests.
    contract_shards = tuple(
        f"ci/contract_shards/{os_name}/{shard}"
        for os_name, shards in (("windows-2022", 6), ("ubuntu-22.04", 2))
        for shard in range(shards)
    )
    checks += [
        Check(
            i,
            "ci.yml",
            groups=frozenset({"contract"}),
            needs=("ci/build_dispatcher_linux", "ci/build_dispatcher_windows_shards"),
        )
        for i in contract_shards
    ]
    checks.append(
        Check(
            "ci/contract_shards_result",
            "ci.yml",
            groups=frozenset({"contract"}),
            needs=contract_shards,
        )
    )
    equivalence_shards = tuple(f"ci/ai_hook_equivalence_shards/{n}" for n in range(3))
    checks += [
        Check(
            i,
            "ci.yml",
            always="the Rust/Python equivalence check is never skipped",
            needs=("ci/build_dispatcher_linux",),
        )
        for i in equivalence_shards
    ]
    checks.append(
        Check(
            "ci/ai_hook_equivalence_shards_result",
            "ci.yml",
            always="the Rust/Python equivalence check is never skipped",
            needs=equivalence_shards,
        )
    )
    for os_name in ("ubuntu-22.04", "macos-26", "windows-2022"):
        checks.append(
            Check(f"rust/rust/{os_name}", "rust.yml", groups=frozenset({"rust"}))
        )
    for wheel in ("macos-universal2", "windows-amd64"):
        checks.append(
            Check(
                f"wheels/macos_windows/{wheel}",
                "wheels.yml",
                groups=frozenset({"wheels"}),
            )
        )
    for tag in (
        "manylinux2014_x86_64",
        "manylinux2014_aarch64",
        "musllinux_1_2_x86_64",
        "musllinux_1_2_aarch64",
    ):
        checks.append(
            Check(f"wheels/linux/{tag}", "wheels.yml", groups=frozenset({"wheels"}))
        )
    for os_name in ("ubuntu-22.04", "macos-15-intel"):
        checks.append(
            Check(
                f"install-scripts/bats/{os_name}",
                "install-scripts.yml",
                groups=frozenset({"install-scripts"}),
                skip_on_draft=False,
            )
        )

    # packages.yml calls build_release_assets.yml, which calls scan_packages.yml.
    pkg = "packages/build_os_packages"
    packages = frozenset({"packages"})
    linux_builds = tuple(
        f"{pkg}/build_os_packages/{r}" for r in ("ubuntu-22.04", "ubuntu-24.04-arm")
    )
    other_builds = tuple(
        f"{pkg}/build_macos_windows_packages/{r}"
        for r in ("windows-2022", "macos-15-intel", "macos-26")
    )
    checks.append(
        Check(
            f"{pkg}/build_sdist",
            "packages.yml",
            always="the sdist ships every tracked file",
        )
    )
    checks += [
        Check(i, "packages.yml", groups=packages) for i in linux_builds + other_builds
    ]
    for runner in ("ubuntu-22.04", "ubuntu-24.04-arm"):
        for image in (
            "debian:stable-20260824",
            "ubuntu:26.04",
            "rockylinux/rockylinux:8",
            "rockylinux/rockylinux:9",
            "opensuse/leap:16.0",
        ):
            checks.append(
                Check(
                    f"{pkg}/linux_package_smoke_tests/{runner}/{image}",
                    "packages.yml",
                    groups=packages,
                    needs=linux_builds,
                )
            )
        checks.append(
            Check(
                f"{pkg}/rhel7_package_smoke_test/{runner}",
                "packages.yml",
                groups=packages,
                needs=linux_builds,
            )
        )
    checks.append(
        Check(
            f"{pkg}/scan_vulnerabilities/scan_vulnerabilities",
            "packages.yml",
            always="current vulnerability data",
            needs=linux_builds + other_builds,
        )
    )
    return checks


CHECKS = _inventory()

# Jobs of pull request workflows that a pull request never runs.
EXCLUDED = {
    "ci-plan/plan": "the report-only planner itself",
    "ci/push_docker_images-unstable": "main pushes only",
    "ci/build_dispatcher_macos": "not on pull requests",
    "ci/build_dispatcher_windows": "not on pull requests",
    "wheels/sdist": "skipped on pull requests",
    "wheels/from_sdist/linux": "needs wheels/sdist",
    "wheels/from_sdist/linux without cargo": "needs wheels/sdist",
    "wheels/from_sdist/macos": "needs wheels/sdist",
    "wheels/from_sdist/windows": "needs wheels/sdist",
}

# First match wins. A rule maps paths to rule groups, or to FULL.
# `*` matches inside one path segment, `**` across segments.
RULES: List[Tuple[str, str, Optional[Set[str]]]] = [
    (".github/**", "workflow or action", FULL),
    ("scripts/ci/**", "CI planner policy", FULL),
    ("ggshield/__init__.py", "package version", FULL),
    ("pyproject.toml", "dependencies and packaging", FULL),
    ("uv.lock", "dependencies", FULL),
    ("hatch_build.py", "packaging", FULL),
    ("setup.cfg", "tool configuration", FULL),
    ("Makefile", "build script", FULL),
    ("rust/Cargo.toml", "Rust dependencies", FULL),
    ("rust/Cargo.lock", "Rust dependencies", FULL),
    ("rust/rust-toolchain.toml", "Rust toolchain", FULL),
    ("rust/build.rs", "Rust build script", FULL),
    ("tests/*", "shared test fixture", FULL),
    # tests/conftest.py validates command output against these schemas.
    ("doc/schemas/**", "JSON output schemas", {"build"}),
    ("doc/**", "documentation", set()),
    ("README.md", "documentation", set()),
    ("CONTRIBUTING.md", "documentation", set()),
    ("SECURITY.md", "documentation", set()),
    ("CHANGELOG.md", "changelog", set()),
    ("changelog.d/**", "changelog", set()),
    (".pre-commit-config.yaml", "lint configuration", set()),
    (".prettierrc.yaml", "lint configuration", set()),
    (".importlinter", "lint configuration", set()),
    ("ggshield/**", "Python source", {"build", "contract", "packages"}),
    (
        "rust/**",
        "Rust source and tests",
        {"build", "contract", "rust", "wheels", "packages"},
    ),
    ("tests/unit/**", "unit tests", {"build"}),
    ("tests/functional/**", "functional tests", {"build"}),
    ("tests/contract/**", "contract tests", {"contract"}),
    ("scripts/install/**", "install scripts", {"install-scripts"}),
    ("scripts/perfbench/**", "benchmark script", set()),
]

_LEGACY_IGNORED = (
    ".pre-commit-config.yaml",
    ".github/dependabot.yml",
    "changelog.d/**",
    "doc/dev/**",
    "CONTRIBUTING.md",
    "SECURITY.md",
)
# The pull_request path filters of the workflows: ("paths" or "paths-ignore", patterns).
TRIGGERS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "rust.yml": (
        "paths",
        ("rust/**", "ggshield/__init__.py", ".github/workflows/rust.yml"),
    ),
    "wheels.yml": (
        "paths",
        (
            ".github/workflows/wheels.yml",
            ".github/actions/build-wheel/**",
            "hatch_build.py",
            "pyproject.toml",
            "scripts/smoke-test-wheel",
            "rust/**",
        ),
    ),
    "install-scripts.yml": (
        "paths",
        ("scripts/install/**", ".github/workflows/install-scripts.yml"),
    ),
    "packages.yml": ("paths-ignore", _LEGACY_IGNORED),
    "perfbench.yml": ("paths-ignore", _LEGACY_IGNORED),
}
# GitHub filters at most 3,000 changed files; past that the plan assumes every workflow triggers.
MAX_FILTERED_FILES = 3000

SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


def _glob_re(pattern: str) -> "re.Pattern[str]":
    parts = re.split(r"(\*\*|\*)", pattern)
    regex = "".join(
        ".*" if p == "**" else "[^/]*" if p == "*" else re.escape(p) for p in parts
    )
    return re.compile(regex + r"\Z")


_COMPILED_RULES = [(_glob_re(p), label, groups) for p, label, groups in RULES]


def classify(path: str) -> Tuple[str, Optional[Set[str]]]:
    """Return (label, groups or FULL) for one path; unknown paths are FULL."""
    for regex, label, groups in _COMPILED_RULES:
        if regex.match(path):
            return label, groups
    return "unclassified", FULL


def workflow_triggered(workflow: str, paths: Optional[List[str]]) -> bool:
    """Whether the workflow's pull_request path filter lets it start; unknown diffs start it."""
    if workflow not in TRIGGERS or not paths or len(paths) > MAX_FILTERED_FILES:
        return True
    return filter_starts(workflow, paths)


def filter_starts(workflow: str, paths: List[str]) -> bool:
    """Whether these paths pass the workflow's pull_request path filter, however many."""
    kind, patterns = TRIGGERS[workflow]
    regexes = [_glob_re(p) for p in patterns]
    matched = [any(regex.match(path) for regex in regexes) for path in paths]
    return any(matched) if kind == "paths" else not all(matched)


class PlanError(Exception):
    """The planner cannot prove a narrow plan: it plans the full suite."""


@dataclass
class Change:
    status: str
    path: str
    old_path: Optional[str] = None

    def paths(self) -> List[str]:
        return [p for p in (self.old_path, self.path) if p]


@dataclass
class Context:
    base: Optional[str] = None
    head: Optional[str] = None
    merge: Optional[str] = None
    event: str = "pull_request"
    action: Optional[str] = None
    number: Optional[int] = None
    draft: bool = False
    # "same-repo", "fork" or "unknown"
    trust: str = "unknown"
    labels: Set[str] = field(default_factory=set)


def context_from_event(event: dict) -> Context:
    pr = event.get("pull_request")
    if not isinstance(pr, dict):
        raise PlanError("the event has no pull_request")
    head_repo = pr["head"].get("repo") or {}
    base_repo = pr["base"].get("repo") or {}
    # A deleted fork has no head repo: treat it as a fork.
    fork = bool(head_repo.get("fork", True)) or head_repo.get(
        "full_name"
    ) != base_repo.get("full_name")
    return Context(
        base=pr["base"]["sha"],
        head=pr["head"]["sha"],
        action=event.get("action"),
        number=pr.get("number"),
        draft=bool(pr.get("draft")),
        trust="fork" if fork else "same-repo",
        labels={label["name"] for label in pr.get("labels") or []},
    )


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotepath=false", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="surrogateescape",
    )
    if result.returncode != 0:
        raise PlanError(f"git {args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def parse_name_status(output: str) -> List[Change]:
    """Parse `git diff --name-status -z`: renames and copies carry two paths."""
    fields = output.split("\0")
    if fields and fields[-1] == "":
        fields.pop()
    changes = []
    i = 0
    while i < len(fields):
        status = fields[i]
        kind = status[:1]
        if kind in ("R", "C") and i + 2 < len(fields):
            changes.append(Change(kind, fields[i + 2], fields[i + 1]))
            i += 3
        elif kind in ("A", "D", "M", "T") and i + 1 < len(fields):
            changes.append(Change(kind, fields[i + 1]))
            i += 2
        else:
            raise PlanError(f"unexpected git diff entry {status!r}")
    return changes


def read_diff(repo: Path, ctx: Context) -> Tuple[str, List[Change]]:
    """Return the merge base and every change from it to head."""
    for name, sha in (
        ("base", ctx.base),
        ("head", ctx.head),
        ("tested merge", ctx.merge),
    ):
        if name != "tested merge" or sha:
            if not sha or not SHA_RE.match(sha):
                raise PlanError(f"{name} SHA is not a full commit SHA: {sha!r}")
            _git(repo, "cat-file", "-e", f"{sha}^{{commit}}")
    merge_base = _git(repo, "merge-base", str(ctx.base), str(ctx.head)).strip()
    if ctx.merge:
        parents = _git(repo, "rev-list", "--parents", "-n", "1", ctx.merge).split()[1:]
        if parents != [ctx.base, ctx.head]:
            raise PlanError("the tested merge commit is not the merge of base and head")
    output = _git(
        repo,
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--name-status",
        "-z",
        "-M",
        merge_base,
        str(ctx.head),
    )
    return merge_base, parse_name_status(output)


def input_digest(repo: Path, rev: str, check: Check) -> str:
    """Hash the policy, every FULL path and every path of the check's groups at `rev`."""
    digest = hashlib.sha256(f"policy {POLICY_VERSION}\n".encode())
    for meta, path, groups in _classified_tree(repo, rev):
        if groups is FULL or check.groups & groups:
            digest.update(f"{meta}\t{path}\0".encode("utf-8", "surrogateescape"))
    return digest.hexdigest()


@functools.lru_cache(maxsize=4)
def _classified_tree(repo: Path, rev: str) -> List[Tuple[str, str, Optional[Set[str]]]]:
    entries = []
    for entry in _git(repo, "ls-tree", "-r", "-z", "--full-tree", rev).split("\0"):
        if entry:
            meta, path = entry.split("\t", 1)
            entries.append((meta, path, classify(path)[1]))
    return entries


def _evidence_verdict(evidence: Optional[dict], digest: Optional[str]) -> Optional[str]:
    """Return None when the evidence proves the check passed on these inputs, else why not."""
    if not evidence:
        return "no baseline result"
    if evidence.get("conclusion") != "success":
        return "baseline result is not a success"
    if evidence.get("trusted") is not True:
        return "baseline result does not come from a trusted run"
    if evidence.get("policy_version") != POLICY_VERSION:
        return "baseline result predates this policy"
    if not digest or evidence.get("input_digest") != digest:
        return "baseline result is stale: its inputs differ"
    return None


def plan(
    ctx: Context,
    changes: Optional[List[Change]],
    full_reasons: Sequence[str] = (),
    merge_base: Optional[str] = None,
    evidence: Optional[Dict[str, dict]] = None,
    digest_of=None,
    durations: Optional[Dict[str, float]] = None,
    force_full: bool = False,
    policy_source: str = "base",
) -> dict:
    """Build the plan. `changes` is None when the diff is unknown."""
    full = list(full_reasons)
    if changes is None and not full:
        full.append("the diff is unknown")
    forced = force_full or FORCE_FULL_LABEL in ctx.labels
    if forced:
        full.append("full run requested")

    groups: Dict[str, List[str]] = {}
    files = []
    for change in changes or []:
        for path in change.paths():
            label, path_groups = classify(path)
            files.append({"status": change.status, "path": path, "rule": label})
            if path_groups is FULL:
                full.append(f"{label}: {path}")
            else:
                for group in path_groups:
                    groups.setdefault(group, []).append(path)

    paths = None if changes is None else [p for c in changes for p in c.paths()]
    triggered = {
        w: forced or workflow_triggered(w, paths) for w in {c.workflow for c in CHECKS}
    }
    by_id = {c.id: c for c in CHECKS}
    entries = {}
    for check in CHECKS:
        entry: Dict[str, object] = {
            "id": check.id,
            "workflow": check.workflow,
            "candidate_saving": False,
        }
        if check.skip_on_draft and ctx.draft:
            entry.update(
                decision="inapplicable", reason="draft PR: runs once marked ready"
            )
        elif check.skip_on_fork and ctx.trust == "fork":
            entry.update(
                decision="inapplicable",
                reason="fork PR: needs secrets, which forks never get",
            )
        elif not triggered[check.workflow]:
            entry.update(
                decision="inapplicable",
                reason=f"{check.workflow} path filter matches no changed file",
            )
        elif full:
            entry.update(decision="run", reason="full suite: " + full[0])
        elif check.always:
            entry.update(decision="run", reason="always runs: " + check.always)
        else:
            touched = sorted({p for g in check.groups for p in groups.get(g, [])})
            if touched:
                more = f" (+{len(touched) - 1} more)" if len(touched) > 1 else ""
                entry.update(
                    decision="run", reason=f"inputs changed: {touched[0]}{more}"
                )
            else:
                entry.update(decision="candidate")
        entries[check.id] = entry

    for check_id, entry in entries.items():
        if entry["decision"] != "candidate":
            continue
        digest = digest_of(by_id[check_id]) if digest_of else None
        proof = (evidence or {}).get(check_id)
        why_not = _evidence_verdict(proof, digest)
        entry["input_digest"] = digest
        if why_not is None and proof is not None:
            entry.update(
                decision="reuse",
                reason="inputs unchanged and a verified baseline passed",
                evidence={"run_id": proof["run_id"], "input_digest": digest},
            )
        else:
            entry.update(
                decision="run",
                reason=f"inputs unchanged, but {why_not}",
                candidate_saving=True,
            )

    # A running check needs the artifacts of its dependencies: they run too.
    changed = True
    while changed:
        changed = False
        for check in CHECKS:
            if entries[check.id]["decision"] != "run":
                continue
            for need in check.needs:
                if (
                    entries[need]["decision"] == "reuse"
                    or entries[need]["candidate_saving"]
                ):
                    entries[need].update(
                        decision="run",
                        reason=f"needed by {check.id}",
                        candidate_saving=False,
                    )
                    entries[need].pop("evidence", None)
                    changed = True

    checks = list(entries.values())
    saved = [e for e in checks if e["decision"] == "reuse" or e["candidate_saving"]]
    minutes = [
        durations[str(e["id"])]
        for e in saved
        if durations and str(e["id"]) in durations
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "policy_version": POLICY_VERSION,
        "policy_source": policy_source,
        "event": {"name": ctx.event, "action": ctx.action, "number": ctx.number},
        "base": ctx.base,
        "head": ctx.head,
        "merge_base": merge_base,
        "tested_merge": ctx.merge,
        "trust": ctx.trust,
        "draft": ctx.draft,
        "mode": "full" if full else "narrow",
        "full_reasons": full,
        "files": files,
        "checks": checks,
        "savings": {
            "checks": len(saved),
            "runner_minutes": round(sum(minutes), 1) if durations else None,
            "unmeasured_checks": len(saved) - len(minutes) if durations else len(saved),
        },
    }


def _md(text: object) -> str:
    """Keep file names from the diff from breaking the summary table or adding Markdown."""
    return (
        re.sub(r"[\r\n]+", " ", str(text))
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("[", "\\[")
        .replace("<", "&lt;")
    )


def render_summary(result: dict) -> str:
    counts: Dict[str, int] = {}
    for entry in result["checks"]:
        counts[entry["decision"]] = counts.get(entry["decision"], 0) + 1
    short = {k: (result[k] or "?")[:9] for k in ("base", "head", "merge_base")}
    savings = result["savings"]
    minutes = savings["runner_minutes"]
    lines = [
        f"## CI plan (report only), policy v{result['policy_version']} from {result['policy_source']}",
        "",
        f"PR #{result['event']['number']} ({result['event']['action']}): base `{short['base']}`, "
        f"head `{short['head']}`, merge base `{short['merge_base']}`, "
        f"{result['trust']}{', draft' if result['draft'] else ''}",
        "",
        f"**Mode: {result['mode']}**, changed paths: {len(result['files'])}. "
        + ", ".join(f"{n} {d}" for d, n in sorted(counts.items()))
        + f". Candidate savings: {savings['checks']} checks"
        + (f", {minutes} runner-minutes" if minutes is not None else "")
        + ".",
    ]
    for reason in result["full_reasons"][:5]:
        lines.append(f"- full because {_md(reason)}")
    if len(result["full_reasons"]) > 5:
        lines.append(f"- and {len(result['full_reasons']) - 5} more reasons")
    lines += ["", "| Check | Decision | Reason |", "| --- | --- | --- |"]
    for e in result["checks"]:
        decision = "run (candidate saving)" if e["candidate_saving"] else e["decision"]
        lines.append(f"| `{e['id']}` | {decision} | {_md(e['reason'])} |")
    return "\n".join(lines) + "\n"


def _full_plan_for_error(ctx: Context, error: Exception, policy_source: str) -> dict:
    return plan(ctx, None, [f"planner error: {error}"], policy_source=policy_source)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--event",
        type=Path,
        required=True,
        help="pull_request event JSON (GITHUB_EVENT_PATH)",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path("."),
        help="git checkout holding base and head",
    )
    parser.add_argument("--merge-sha", help="commit the checks test (GITHUB_SHA)")
    parser.add_argument(
        "--evidence", type=Path, help="JSON of verified baseline results by check ID"
    )
    parser.add_argument(
        "--durations", type=Path, help="JSON of runner-minutes by check ID"
    )
    parser.add_argument(
        "--force-full", action="store_true", help="plan every applicable check"
    )
    parser.add_argument("--policy-source", default="base", choices=("base", "head"))
    parser.add_argument("--output", type=Path, help="write the JSON plan here")
    parser.add_argument(
        "--summary", type=Path, help="append the Markdown summary here, not to stdout"
    )
    args = parser.parse_args(argv)

    ctx = Context()
    try:
        ctx = context_from_event(json.loads(args.event.read_text(encoding="utf-8")))
        ctx.merge = args.merge_sha or None
        evidence = (
            json.loads(args.evidence.read_text(encoding="utf-8"))
            if args.evidence
            else {}
        )
        durations = (
            json.loads(args.durations.read_text(encoding="utf-8"))
            if args.durations
            else None
        )
        try:
            merge_base, changes = read_diff(args.repo, ctx)
            reasons: List[str] = []
        except PlanError as error:
            merge_base, changes, reasons = None, None, [str(error)]
        result = plan(
            ctx,
            changes,
            reasons,
            merge_base=merge_base,
            evidence=evidence,
            # The checks test the merge commit, which also holds base changes since the merge base.
            digest_of=lambda check: input_digest(
                args.repo, str(ctx.merge or ctx.head), check
            ),
            durations=durations,
            force_full=args.force_full,
            policy_source=args.policy_source,
        )
    except Exception as error:  # Fail closed: any failure plans the full suite.
        result = _full_plan_for_error(ctx, error, args.policy_source)

    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    summary = render_summary(result)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as stream:
            stream.write(summary)
    else:
        sys.stdout.write(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
