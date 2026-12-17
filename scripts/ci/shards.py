#!/usr/bin/env python3
"""Split a pytest suite across CI runners and prove every test ran exactly once.

Each shard job collects the whole suite (``--collect-only`` with
``shard_plugin.py --shard-inventory``), then ``plan`` picks its share and
``shard_plugin.py`` runs it and writes a report. ``check`` reads every report,
plans the split again on its own and fails on any missing, duplicate, unknown,
crashed, empty or failed shard or test.

The split is deterministic: tests are weighted by the mean duration of their
group (the first folder below ``--root``) from the durations file, and a group
the file does not know gets the median weight. Stand-alone script, standard
library only.
"""

import argparse
import hashlib
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional


def group_of(nodeid: str, root: str) -> str:
    path = nodeid.split("::", 1)[0]
    prefix = root.rstrip("/") + "/"
    if path.startswith(prefix):
        path = path[len(prefix) :]
    return path.split("/", 1)[0]


def digest(lines: List[str]) -> str:
    return hashlib.sha256("".join(f"{x}\n" for x in lines).encode()).hexdigest()


def partition(
    inventory: List[str], root: str, table: Dict[str, float], shards: int
) -> List[List[str]]:
    """Longest-processing-time first: heaviest test to the lightest shard."""
    fallback = statistics.median(table.values()) if table else 1.0

    def weight(nodeid: str) -> float:
        return table.get(group_of(nodeid, root), fallback)

    loads = [0.0] * shards
    buckets: List[List[str]] = [[] for _ in range(shards)]
    for nodeid in sorted(inventory, key=lambda n: (-weight(n), n)):
        k = min(range(shards), key=lambda i: (loads[i], i))
        loads[k] += weight(nodeid)
        buckets[k].append(nodeid)
    return [sorted(b) for b in buckets]


def load_table(path: Optional[str]) -> Dict[str, float]:
    if not path or not Path(path).exists():
        return {}
    return json.loads(Path(path).read_text(encoding="utf-8"))["seconds_per_case"]


def make_plan(
    inventory: List[str], root: str, table: Dict[str, float], shards: int, shard: int
) -> dict:
    return {
        "shard": shard,
        "shards": shards,
        "root": root,
        "inventory": inventory,
        "inventory_sha256": digest(inventory),
        "selected": partition(inventory, root, table, shards)[shard],
    }


def durations_table(reports: List[dict], root: str) -> Dict[str, float]:
    per_group = defaultdict(list)
    for report in reports:
        for nodeid, result in report.get("results", {}).items():
            per_group[group_of(nodeid, root)].append(result["duration"])
    return {g: round(statistics.mean(d), 3) for g, d in sorted(per_group.items())}


def check(
    reports: List[dict], root: str, table: Dict[str, float], shards: int
) -> List[str]:
    """Every problem found, one line each, naming the shard and the test."""
    problems: List[str] = []
    by_shard: Dict[int, dict] = {}
    for report in reports:
        k = report.get("shard")
        if not isinstance(k, int) or not 0 <= k < shards:
            problems.append(f"unknown shard {k!r} (expected 0..{shards - 1})")
        elif k in by_shard:
            problems.append(f"shard {k}: reported twice (duplicate shard)")
        else:
            by_shard[k] = report
    for k in range(shards):
        if k not in by_shard:
            problems.append(f"shard {k}: no report (crashed, cancelled or never ran)")
    if not by_shard:
        return problems

    inventory = by_shard[min(by_shard)]["inventory"]
    if not inventory:
        problems.append("nothing collected")
    for nodeid, n in sorted(Counter(inventory).items()):
        if n > 1:
            problems.append(f"DUPLICATE node ID {nodeid} collected {n} times")
    expected = partition(inventory, root, table, shards)

    seen: Dict[str, List[int]] = defaultdict(list)
    for k, report in sorted(by_shard.items()):
        if report.get("shards") != shards:
            problems.append(f"shard {k}: planned for {report.get('shards')} shards")
        if report["inventory"] != inventory or report.get("inventory_sha256") != digest(
            report["inventory"]
        ):
            problems.append(f"shard {k}: collected a different inventory")
        selected = report.get("selected", [])
        if selected != expected[k]:
            problems.append(f"shard {k}: ran a different selection than planned")
        results = report.get("results", {})
        if selected and not results:
            problems.append(f"shard {k}: ran nothing (crashed or empty)")
        for nodeid in sorted(set(selected) - set(results)):
            problems.append(f"NOT RUN {nodeid} (shard {k})")
        for nodeid in sorted(set(results) - set(selected)):
            problems.append(f"UNKNOWN {nodeid} (shard {k})")
        failed = False
        for nodeid, result in sorted(results.items()):
            seen[nodeid].append(k)
            if result["outcome"] in ("failed", "error"):
                failed = True
                problems.append(f"FAILED {nodeid} (shard {k})")
        status = report.get("exitstatus")
        if status not in (0, 1) or (status == 1) != failed:
            problems.append(f"shard {k}: pytest exited with {status}")
    for nodeid, ks in sorted(seen.items()):
        if len(ks) > 1:
            problems.append(f"DUPLICATE {nodeid} ran in shards {ks}")
    return problems


def summary(reports: List[dict]) -> List[str]:
    lines = []
    skips: Counter = Counter()
    for report in sorted(reports, key=lambda r: str(r.get("shard"))):
        results = report.get("results", {}).values()
        outcomes = Counter(r["outcome"] for r in results)
        seconds = sum(r["duration"] for r in results)
        counts = ", ".join(f"{n} {o}" for o, n in sorted(outcomes.items()))
        lines.append(
            f"shard {report.get('shard')}: {len(results)} tests"
            f" ({counts or 'none'}), {seconds:.0f}s of test time"
        )
        skips.update(r.get("reason", "") for r in results if r["outcome"] == "skipped")
    for reason, n in sorted(skips.items()):
        lines.append(f"skipped {n}: {reason}")
    return lines


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "check"):
        p = sub.add_parser(name)
        p.add_argument(
            "--root", required=True, help="Suite folder, e.g. tests/contract"
        )
        p.add_argument("--durations", help="seconds_per_case JSON (optional)")
        p.add_argument("--shards", type=int, required=True)
    plan = sub.choices["plan"]
    plan.add_argument("--inventory", required=True, help="From --shard-inventory")
    plan.add_argument("--shard", type=int, required=True)
    plan.add_argument("--out", required=True)
    chk = sub.choices["check"]
    chk.add_argument("reports", nargs="*", help="--shard-report files")
    chk.add_argument("--durations-out", help="Write the measured durations here")
    args = parser.parse_args(argv)
    if args.shards < 1:
        parser.error("--shards must be at least 1")
    table = load_table(args.durations)

    if args.command == "plan":
        if not 0 <= args.shard < args.shards:
            parser.error("--shard must be in 0..shards-1")
        text = Path(args.inventory).read_text(encoding="utf-8")
        result = make_plan(text.splitlines(), args.root, table, args.shards, args.shard)
        Path(args.out).write_text(json.dumps(result, indent=1), encoding="utf-8")
        print(
            f"shard {args.shard}/{args.shards}: {len(result['selected'])} of"
            f" {len(result['inventory'])} tests"
        )
        return 0

    reports = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.reports]
    for line in summary(reports):
        print(line)
    problems = check(reports, args.root, table, args.shards)
    if args.durations_out:
        out = {"seconds_per_case": durations_table(reports, args.root)}
        Path(args.durations_out).write_text(json.dumps(out, indent=2) + "\n", "utf-8")
    for line in problems:
        print(line)
    total = len(set().union(*(r.get("results", {}) for r in reports))) if reports else 0
    print(
        f"RESULT: {'FAIL' if problems else 'OK'}, {total} tests in {args.shards} shards"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
