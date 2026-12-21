#!/usr/bin/env python3
"""Delete main's GitHub Actions cache entries that no run restores again.

Keys of a family (`--current PREFIX=SUFFIX`) that differ only by the suffix form a group, such
as one OS of a Rust family. A group loses its other keys only once it holds the current one, so
a failed or running save never costs the previous generation. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from ci_gate import api


def stale_entries(entries: List[dict], current: Dict[str, str]) -> List[dict]:
    """The entries to delete: other keys of every group that holds its current key."""
    stale = []
    for prefix, suffix in current.items():
        groups = defaultdict(list)
        for entry in entries:
            key = entry["key"]
            if key.startswith(prefix) and len(key) >= len(prefix) + len(suffix):
                groups[key[: -len(suffix)]].append(entry)
        for stem, members in groups.items():
            if any(m["key"] == stem + suffix for m in members):
                stale += [m for m in members if m["key"] != stem + suffix]
    return stale


def parse_current(values: Sequence[str]) -> Dict[str, str]:
    current = {}
    for value in values:
        prefix, sep, suffix = value.partition("=")
        # An empty suffix, as hashFiles gives when no file matches, would match every key.
        if not sep or not prefix or len(suffix) < 8:
            raise SystemExit(
                f"--current needs PREFIX=SUFFIX, suffix 8+ chars: {value!r}"
            )
        current[prefix] = suffix
    return current


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--ref", default="refs/heads/main")
    parser.add_argument(
        "--current", action="append", required=True, metavar="PREFIX=SUFFIX"
    )
    parser.add_argument(
        "--snapshot", type=Path, help="read the entries from this API response"
    )
    parser.add_argument("--dry-run", action="store_true", help="list, delete nothing")
    args = parser.parse_args(argv)
    current = parse_current(args.current)
    token = os.environ.get("GITHUB_TOKEN", "")

    if args.snapshot:
        listing = json.loads(args.snapshot.read_text(encoding="utf-8"))
    else:
        ref = urllib.parse.quote(args.ref, safe="")
        listing = api(f"repos/{args.repo}/actions/caches?per_page=100&ref={ref}", token)
    entries = [e for e in listing["actions_caches"] if e["ref"] == args.ref]

    stale = stale_entries(entries, current)
    for entry in sorted(stale, key=lambda e: e["key"]):
        print(
            f"{'would delete' if args.dry_run else 'delete'} {entry['size_in_bytes'] / 1e6:6.0f} MB  {entry['key']}"
        )
        if args.dry_run:
            continue
        try:
            api(
                f"repos/{args.repo}/actions/caches/{entry['id']}",
                token,
                method="DELETE",
            )
        except urllib.error.HTTPError as error:
            # Already gone: evicted, or deleted by hand.
            if error.code != 404:
                raise
    total = sum(e["size_in_bytes"] for e in stale) / 1e6
    print(f"{len(stale)} of {len(entries)} entries of {args.ref}, {total:.0f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
