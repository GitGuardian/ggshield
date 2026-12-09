"""Expected output of a test: saving it (--record) and comparing with it.

    expected/
      expected.yaml   exit code, and how each output is compared
      stdout.json     stdout when it is JSON (pretty-printed, compared as data)
      stdout.txt      stdout otherwise
      stderr.txt      absent when stderr must be empty
      files/          files the command wrote: see expected_files.py

`expected.yaml`:

    exit_code: 0                 # or a hand-written list of accepted codes
    stdout: full                 # compared exactly with stdout.json or stdout.txt
    stderr:
      contains: [--recursive]    # hand-written: only these words must appear
      matches: ['^Usage: ']      # hand-written: each regex must match a part
      absent: [--all]            # optional: these words must not appear
    files: ...                   # written files: see expected_files.py
    browser:                     # web login only: what the localhost server
    - 301 {{mock_url}}/authenticated  # answered each call (browser.py)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import yaml

from . import expected_files
from .expected_files import CompareMode, WrittenFiles
from .files import read_utf8, write_utf8
from .text import canonical_json, comparable_data, comparable_text, diff, indent


STREAMS = ("stdout", "stderr")
ABSENT = "absent"
# The hand-written modes of a stream, which check only parts of it
PARTIAL_MODES = {CompareMode.CONTAINS.value, CompareMode.MATCHES.value}
# A stream's mode in expected.yaml: "full", or {"contains": [...], "matches": [...]}
# with one or both keys, and optionally "absent": [...]
StreamMode = Union[str, Dict[str, List[str]]]


@dataclass
class Outputs:
    exit_code: int
    stdout: str
    stderr: str
    written: WrittenFiles = field(default_factory=WrittenFiles)
    # Web login (`browser:` in test.yaml): the answer to each call, else None
    browser: Optional[List[str]] = None


def _as_json(text: str) -> Optional[Any]:
    stripped = text.strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        return json.loads(stripped)
    except ValueError:
        return None


def _load_spec(expected_dir: Path) -> Dict[str, Any]:
    spec_path = expected_dir / "expected.yaml"
    if not spec_path.exists():
        return {}
    return yaml.safe_load(read_utf8(spec_path)) or {}


def record(expected_dir: Path, outputs: Outputs) -> None:
    """Save outputs as the expected output. Hand-written `contains` and `matches`
    modes are kept, and so is a list of exit codes that holds the actual one."""
    expected_dir.mkdir(parents=True, exist_ok=True)
    previous = _load_spec(expected_dir)
    previous_code = previous.get("exit_code")
    keep_codes = isinstance(previous_code, list) and outputs.exit_code in previous_code
    spec: Dict[str, Any] = {
        "exit_code": previous_code if keep_codes else outputs.exit_code
    }

    for stream in STREAMS:
        mode: StreamMode = previous.get(stream, CompareMode.FULL.value)
        spec[stream] = mode
        for suffix in (".json", ".txt"):
            (expected_dir / f"{stream}{suffix}").unlink(missing_ok=True)
        if mode != CompareMode.FULL:
            continue
        text = getattr(outputs, stream)
        if not text:
            continue  # absent file = must be empty
        data = _as_json(text)
        if data is not None:
            write_utf8(expected_dir / f"{stream}.json", canonical_json(data))
        else:
            write_utf8(expected_dir / f"{stream}.txt", text)

    spec.update(expected_files.record(expected_dir, outputs.written, previous))
    if outputs.browser is not None:
        spec["browser"] = outputs.browser

    write_utf8(
        expected_dir / "expected.yaml",
        yaml.safe_dump(spec, sort_keys=False, default_flow_style=False),
    )


def compare(expected_dir: Path, outputs: Outputs) -> List[str]:
    """Return one readable failure section per output that does not match."""
    if not (expected_dir / "expected.yaml").exists():
        return [f"No expected output in {expected_dir}: record it with --record."]

    spec = _load_spec(expected_dir)
    failures = []

    expected_code = spec.get("exit_code")
    accepted = expected_code if isinstance(expected_code, list) else [expected_code]
    if outputs.exit_code not in accepted:
        failures.append(f"exit code: expected {expected_code}, got {outputs.exit_code}")

    for stream in STREAMS:
        actual = getattr(outputs, stream)
        mode: StreamMode = spec.get(stream, CompareMode.FULL.value)
        if mode == CompareMode.FULL:
            failure = _compare_full(expected_dir, stream, actual)
        elif _is_partial_mode(mode):
            assert isinstance(mode, dict)
            failure = _compare_partial(
                stream,
                mode.get(CompareMode.CONTAINS) or [],
                mode.get(CompareMode.MATCHES) or [],
                mode.get(ABSENT) or [],
                actual,
            )
        else:
            failure = f"{stream}: unknown compare mode {mode!r} in expected.yaml"
        if failure:
            failures.append(failure)

    failures += expected_files.compare(expected_dir, outputs.written, spec)

    expected_browser = spec.get("browser")
    if expected_browser != outputs.browser:
        failures.append(
            f"browser (callback answer): expected {expected_browser!r},"
            f" got {outputs.browser!r}"
        )
    return failures


def _is_partial_mode(mode: StreamMode) -> bool:
    """Whether `mode` is a valid hand-written mode: `contains` or `matches`, with
    `absent` optional, each a list of strings, and each regex valid."""
    if not isinstance(mode, dict) or not set(mode) & PARTIAL_MODES:
        return False
    if not set(mode) <= PARTIAL_MODES | {ABSENT}:
        return False
    for values in mode.values():
        if values is not None and not (
            isinstance(values, list) and all(isinstance(v, str) for v in values)
        ):
            return False
    try:
        for pattern in mode.get(CompareMode.MATCHES) or []:
            re.compile(pattern)
    except re.error:
        return False
    return True


def _compare_full(expected_dir: Path, stream: str, actual: str) -> Optional[str]:
    json_path = expected_dir / f"{stream}.json"
    if json_path.exists():
        expected_data = json.loads(read_utf8(json_path))
        actual_data = _as_json(actual)
        if actual_data is None:
            return f"{stream}: expected JSON, got:\n{indent(actual or '<empty>')}"
        expected_json = canonical_json(comparable_data(expected_data))
        actual_json = canonical_json(comparable_data(actual_data))
        if actual_json == expected_json:
            return None
        return f"{stream} (JSON, compared as data):\n" + diff(
            expected_json,
            actual_json,
            f"expected/{json_path.name}",
        )

    txt_path = expected_dir / f"{stream}.txt"
    expected = comparable_text(read_utf8(txt_path) if txt_path.exists() else "")
    actual = comparable_text(actual)
    if actual == expected:
        return None
    return f"{stream}:\n" + diff(expected, actual, f"expected/{txt_path.name}")


def _compare_partial(
    stream: str,
    words: List[str],
    patterns: List[str],
    absent: List[str],
    actual: str,
) -> Optional[str]:
    """Each word must appear in `actual`, each regex must match a part of it, and
    each absent word must not appear. `^` and `$` match at each line. A regex is
    searched in the text as compared: on Windows, write / for a path separator."""
    text = comparable_text(actual)
    missing = [repr(word) for word in words if comparable_text(word) not in text]
    missing += [
        f"/{pattern}/"
        for pattern in patterns
        if not re.search(pattern, text, re.MULTILINE)
    ]
    present = [repr(word) for word in absent if comparable_text(word) in text]
    if not missing and not present:
        return None
    problems = []
    if missing:
        problems.append(f"missing {', '.join(missing)}")
    if present:
        problems.append(f"unexpected {', '.join(present)}")
    return f"{stream}: {'; '.join(problems)} in:\n" + indent(actual or "<empty>")
