#!/usr/bin/env python3
"""Benchmark the contract tests with and without --per-case-setup.

Runs the contract suite several times per mode and worker count, interleaving the
modes, and reports per case: CPU time of pytest and every process it started,
step wall time, and p50/p90 test duration. It also checks that both modes run the
same cases with the same outcomes. See scripts/README.md.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple


MODES = {"shared": [], "per-case": ["--per-case-setup"]}

# Access rights AssignProcessToJobObject needs
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001

# Sandbox paths in failure texts (pytest's temporary folders, then the test's
# own folder), the only part that differs between two runs of the same failure
_SANDBOX_PATH = re.compile(
    r"\S*pytest-of-[^/\\\s]+[/\\]pytest-\d+[/\\](?:popen-gw\d+[/\\])?"
    r"(?:sandboxes\d+[/\\])?[^/\\\s]+"
)


def run_measured(argv: List[str], log: Path) -> Tuple[int, float, float, Optional[int]]:
    """(exit code, wall seconds, CPU seconds of the process tree, processes
    started or None when unknown)."""
    with log.open("wb") as output:
        if sys.platform == "win32":
            return _run_in_job(argv, output)
        import resource

        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.perf_counter()
        code = subprocess.run(argv, stdout=output, stderr=subprocess.STDOUT).returncode
        wall = time.perf_counter() - start
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
    # Waited-for descendants only: every process the tests start is waited for
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    return code, wall, cpu, None


def _run_in_job(argv: List[str], output) -> Tuple[int, float, float, Optional[int]]:
    """Windows: a Job Object adds up the CPU time of every process in it,
    including the ones that already exited."""
    assert sys.platform == "win32"
    import ctypes
    from ctypes import wintypes

    class Accounting(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_int64),
            ("TotalKernelTime", ctypes.c_int64),
            ("ThisPeriodTotalUserTime", ctypes.c_int64),
            ("ThisPeriodTotalKernelTime", ctypes.c_int64),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.OpenProcess.restype = wintypes.HANDLE
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    start = time.perf_counter()
    proc = subprocess.Popen(argv, stdout=output, stderr=subprocess.STDOUT)
    # shortcut: assigned after start; pytest starts no process before it has
    # loaded its plugins, far later than this. Use CREATE_SUSPENDED if it ever does.
    process = kernel32.OpenProcess(
        _PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, proc.pid
    )
    if not process or not kernel32.AssignProcessToJobObject(
        wintypes.HANDLE(job), wintypes.HANDLE(process)
    ):
        proc.kill()
        raise ctypes.WinError(ctypes.get_last_error())
    kernel32.CloseHandle(wintypes.HANDLE(process))
    code = proc.wait()
    wall = time.perf_counter() - start
    info = Accounting()
    if not kernel32.QueryInformationJobObject(
        wintypes.HANDLE(job), 1, ctypes.byref(info), ctypes.sizeof(info), None
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    kernel32.CloseHandle(wintypes.HANDLE(job))
    cpu = (info.TotalUserTime + info.TotalKernelTime) / 1e7  # 100 ns units
    return code, wall, cpu, info.TotalProcesses


def read_junit(path: Path) -> Dict[str, Tuple[str, float, str]]:
    """Test id -> (outcome, seconds, failure text without sandbox paths)."""
    results = {}
    for case in ET.parse(path).iter("testcase"):
        outcome, text = "passed", ""
        for kind in ("failure", "error", "skipped"):
            element = case.find(kind)
            if element is not None:
                outcome = kind
                text = _SANDBOX_PATH.sub("<sandbox>", element.text or "")
                break
        test_id = f"{case.get('classname')}::{case.get('name')}"
        results[test_id] = (outcome, float(case.get("time") or 0), text)
    return results


def percentile(values: List[float], fraction: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def summarize(run: dict, results: Dict[str, Tuple[str, float, str]]) -> dict:
    durations = [
        seconds for outcome, seconds, _ in results.values() if outcome != "skipped"
    ]
    cases = len(durations)
    return {
        **run,
        "cases": cases,
        "outcomes": {
            o: sum(1 for r in results.values() if r[0] == o)
            for o in ("passed", "failure", "error", "skipped")
        },
        "cpu_per_case": run["cpu"] / cases if cases else None,
        "wall_per_case": run["wall"] / cases if cases else None,
        "p50": percentile(durations, 0.5),
        "p90": percentile(durations, 0.9),
    }


def parity(by_mode: Dict[str, List[Dict[str, Tuple[str, float, str]]]]) -> List[str]:
    """Differences in test ids, outcomes and failure texts, across every run."""
    differences = []
    runs = [(mode, i, r) for mode, rs in by_mode.items() for i, r in enumerate(rs)]
    if not runs:
        return differences
    ref_mode, ref_index, reference = runs[0]
    for mode, index, results in runs[1:]:
        label = f"{mode}#{index + 1} vs {ref_mode}#{ref_index + 1}"
        for test_id in sorted(set(reference) ^ set(results)):
            differences.append(f"{label}: {test_id} ran in one only")
        for test_id in sorted(set(reference) & set(results)):
            (a, _, text_a), (b, _, text_b) = reference[test_id], results[test_id]
            if a != b:
                differences.append(f"{label}: {test_id} {a} vs {b}")
            elif text_a != text_b:
                differences.append(f"{label}: {test_id} fails differently")
    return differences


def _median(group: List[dict], key: str) -> Optional[float]:
    values = [row[key] for row in group if row[key] is not None]
    return statistics.median(values) if values else None


def _cell(value: Optional[float], scale: float = 1, digits: int = 0) -> str:
    return "" if value is None else f"{value * scale:.{digits}f}"


def report(rows: List[dict], differences: List[str]) -> str:
    lines = [
        "| mode | workers | runs | cases | CPU/case ms | wall/case ms | p50 ms"
        " | p90 ms | wall s | processes |",
        "|--|--|--|--|--|--|--|--|--|--|",
    ]
    groups: Dict[Tuple[str, int], List[dict]] = {}
    for row in rows:
        groups.setdefault((row["mode"], row["workers"]), []).append(row)
    for (mode, workers), group in sorted(groups.items(), key=lambda g: g[0][::-1]):
        cells = [
            mode,
            str(workers or "serial"),
            str(len(group)),
            str(group[0]["cases"]),
            _cell(_median(group, "cpu_per_case"), 1000),
            _cell(_median(group, "wall_per_case"), 1000),
            _cell(_median(group, "p50"), 1000),
            _cell(_median(group, "p90"), 1000),
            _cell(_median(group, "wall"), digits=1),
            _cell(_median(group, "processes")),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    for workers in sorted({w for _, w in groups}):
        shared = groups.get(("shared", workers), [])
        per_case = groups.get(("per-case", workers), [])
        changes = []
        for key in ("cpu_per_case", "wall_per_case"):
            new, old = _median(shared, key), _median(per_case, key)
            if new is not None and old:
                changes.append(
                    f"{key.replace('_per_case', '')}/case {new / old - 1:+.1%}"
                )
        if changes:
            lines.append(
                f"\nshared vs per-case, {workers or 'serial'}: " + ", ".join(changes)
            )
    lines.append(
        "\nParity: identical ids, outcomes and failures in every run"
        if not differences
        else f"\nParity: {len(differences)} difference(s):\n" + "\n".join(differences)
    )
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="*", default=["tests/contract"])
    parser.add_argument("--impl", choices=["python", "rust"], default="rust")
    parser.add_argument("--rust-bin", help="Rust dispatcher, as for pytest --rust-bin")
    parser.add_argument(
        "--workers", type=int, nargs="+", default=[0, 4], help="0 = serial"
    )
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--modes", nargs="+", choices=list(MODES), default=list(MODES))
    parser.add_argument("--out", type=Path, default=Path("contract-bench"))
    args = parser.parse_args(argv)
    if args.impl == "rust" and not args.rust_bin:
        parser.error("--impl=rust needs --rust-bin")

    args.out.mkdir(parents=True, exist_ok=True)
    rows: List[dict] = []
    missing: List[str] = []
    by_mode: Dict[str, List[Dict[str, Tuple[str, float, str]]]] = {
        m: [] for m in args.modes
    }
    for workers in args.workers:
        for repetition in range(1, args.repeat + 1):
            for mode in args.modes:  # interleaved, so drift hits both modes alike
                name = f"{mode}-w{workers}-r{repetition}"
                junit = args.out / f"{name}.xml"
                command = [
                    sys.executable, "-m", "pytest", *args.paths,
                    # The harness's own tests are not contract cases
                    "--ignore=tests/contract/harness",
                    "-n", str(workers), f"--impl={args.impl}", f"--junitxml={junit}",
                    *([f"--rust-bin={args.rust_bin}"] if args.rust_bin else []),
                    *MODES[mode],
                ]  # fmt: skip
                log = args.out / f"{name}.log"
                # Never read a file left by an earlier run
                junit.unlink(missing_ok=True)
                code, wall, cpu, processes = run_measured(command, log)
                if not junit.exists():
                    missing.append(f"{name}: no results (exit {code}), see {log}")
                    print(missing[-1], flush=True)
                    continue
                results = read_junit(junit)
                row = summarize(
                    {"mode": mode, "workers": workers, "repetition": repetition,
                     "exit_code": code, "wall": wall, "cpu": cpu, "processes": processes},
                    results,
                )  # fmt: skip
                rows.append(row)
                by_mode[mode].append(results)
                (args.out / "runs.json").write_text(json.dumps(rows, indent=1) + "\n")
                print(
                    f"{name}: exit {code}, {row['cases']} cases, wall {wall:.1f}s, CPU {cpu:.1f}s",
                    flush=True,
                )
    differences = missing + parity(by_mode)
    text = report(rows, differences)
    (args.out / "summary.md").write_text(text + "\n")
    print(text)
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
