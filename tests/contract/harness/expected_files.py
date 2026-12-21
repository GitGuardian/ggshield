"""Files the command wrote: how they are stored in expected/ and compared.

    expected/files/<work|home|config|data>/<path>   files created or changed

and their entries in expected.yaml:

    files:                       # how each file is compared (kept on re-record)
      config/auth_config.yaml: data   # parsed (YAML/JSON/TOML) and compared as data
      work/notes.txt: full            # exact text (after placeholders)
      work/settings.ini: bytes        # hand-set: exact bytes, as written
    file_modes:                  # permissions (not on Windows)
      config/auth_config.yaml: '0600'
    deleted_files: [config/auth_config.yaml]   # only when the command deletes some

Written files get placeholders and \\n line endings, like outputs. Only text
files are supported: no ported command writes a binary file (plugin install
does, and plugins are not ported), so a binary one fails the run. A file set to
`bytes` by hand is the exception: it is kept and compared byte for byte, with
no placeholders and its own line endings and encoding (CRLF, cp1252).

Git refuses to track a path containing a `.git` folder, so a `.git` folder is
stored as `_git` under expected/files/ (expected.yaml keeps the real path).
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import AbstractSet, Any, Callable, Dict, List, Optional, Set

import yaml


if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from .files import decode_text, read_utf8, write_utf8
from .sandbox import CHECKS_PERMISSIONS, FileState, is_git_config
from .text import (
    canonical_json,
    comparable_data,
    comparable_text,
    diff,
    indent,
    unix_newlines,
)


# A `hooksPath = <value>` line of a git config file (keys ignore case)
_HOOKS_PATH_LINE = re.compile(r"^(\s*hookspath\s*=)(.*)$", re.IGNORECASE | re.MULTILINE)


def _comparable(key: str, text: str) -> str:
    """Windows paths in the `hooksPath` values of a git config file, with
    forward slashes: see is_git_config()."""
    if os.name == "nt" and is_git_config(Path(key).name):
        return _HOOKS_PATH_LINE.sub(
            lambda m: m.group(1) + m.group(2).replace("\\\\", "/"), text
        )
    return text


class BinaryFileWritten(Exception):
    """The command wrote a file that is not UTF-8 text."""


class CompareMode(str, Enum):
    """How an output is compared with expected/. Loaded from expected.yaml as
    plain strings, which compare equal to these members."""

    FULL = "full"  # exact text, after placeholders: streams and files
    DATA = "data"  # parsed YAML/JSON/TOML, compared as data: written files only
    CONTAINS = "contains"  # {contains: [words]}, hand-written: streams only
    MATCHES = "matches"  # {matches: [regexes]}, hand-written: streams only
    BYTES = "bytes"  # exact bytes, no placeholders, hand-set: written files only


# Written files compared as data by default when recorded; others in full
DATA_EXTENSIONS = (".yaml", ".yml", ".json", ".toml")

_PLACEHOLDER = re.compile(r"\{\{(\w+)\}\}")

# Files operating systems drop in folders on their own: never a recording
_OS_JUNK = {".DS_Store", "Thumbs.db", "desktop.ini"}

# How a `.git` folder is stored under expected/files/ (see the module docstring)
_STORED_GIT_FOLDER = "_git"


@dataclass
class WrittenFiles:
    # Files the command created or changed, keyed <folder>/<path>
    # Text content, placeholders applied
    files: Dict[str, str] = field(default_factory=dict)
    # Their permissions, e.g. {"config/auth_config.yaml": "0600"}
    # (`file_modes` in expected.yaml)
    permissions: Dict[str, str] = field(default_factory=dict)
    deleted: List[str] = field(default_factory=list)
    # Files compared as `bytes`: their content as written
    raw: Dict[str, bytes] = field(default_factory=dict)

    @classmethod
    def from_changes(
        cls,
        written: Dict[str, FileState],
        deleted: List[str],
        collapse: Callable[[str], str],
        raw_keys: AbstractSet[str] = frozenset(),
    ) -> WrittenFiles:
        """`raw_keys`: the files compared as `bytes` (see bytes_keys()), kept
        as written; the others must be UTF-8 text."""
        texts = {
            key: decode_text(data)
            for key, (data, _) in written.items()
            if key not in raw_keys
        }
        binary = sorted(key for key, text in texts.items() if text is None)
        if binary:
            raise BinaryFileWritten(
                "The command wrote binary files, which contract tests don't"
                " support (text files only, or `bytes` set by hand under"
                " `files:` in expected.yaml): " + ", ".join(binary)
            )
        return cls(
            files={
                key: _comparable(key, collapse(unix_newlines(text)))
                for key, text in texts.items()
                if text is not None
            },
            raw={key: data for key, (data, _) in written.items() if key in raw_keys},
            permissions=(
                {key: f"{mode:04o}" for key, (_, mode) in written.items()}
                if CHECKS_PERMISSIONS
                else {}
            ),
            deleted=deleted,
        )


def bytes_keys(expected_dir: Path) -> Set[str]:
    """The files expected.yaml compares as `bytes`."""
    path = expected_dir / "expected.yaml"
    if not path.exists():
        return set()
    modes = (yaml.safe_load(read_utf8(path)) or {}).get("files") or {}
    return {key for key, mode in modes.items() if mode == CompareMode.BYTES}


def record(
    expected_dir: Path, written: WrittenFiles, previous: Dict[str, Any]
) -> Dict[str, Any]:
    """Save the files under expected/files/ and return their expected.yaml
    entries. Compare modes edited by hand in `previous` are kept."""
    files_dir = expected_dir / "files"
    if files_dir.exists():
        shutil.rmtree(files_dir)
    for key, content in written.files.items():
        path = files_dir / stored_path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        write_utf8(path, content)
    for key, data in written.raw.items():
        path = files_dir / stored_path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    entries: Dict[str, Any] = {}
    previous_compare_modes = previous.get("files") or {}
    if written.files or written.raw:
        entries["files"] = {
            key: previous_compare_modes.get(key, default_compare_mode(key))
            for key in sorted([*written.files, *written.raw])
        }
    if written.permissions:
        entries["file_modes"] = dict(sorted(written.permissions.items()))
    if written.deleted:
        entries["deleted_files"] = written.deleted
    return entries


def compare(
    expected_dir: Path, written: WrittenFiles, spec: Dict[str, Any]
) -> List[str]:
    """Failures for written files: missing and unexpected files, then file by
    file (content, then permissions), then deletions."""
    files_dir = expected_dir / "files"
    recorded = _recorded_keys(files_dir)
    actual = set(written.files) | set(written.raw)
    failures = [
        f"file {key}: expected to be written, but was not"
        for key in sorted(recorded - actual)
    ]
    failures += [
        f"file {key}: written, but not expected:\n"
        + indent(
            (written.files[key] or "<empty>")
            if key in written.files
            else _bytes_lines(written.raw[key])
        )
        for key in sorted(actual - recorded)
    ]
    compare_modes = spec.get("files") or {}
    expected_permissions = spec.get("file_modes") or {}
    for key in sorted(recorded & actual):
        mode = compare_modes.get(key, default_compare_mode(key))
        for failure in (
            (
                _compare_bytes(
                    key, (files_dir / stored_path(key)).read_bytes(), written.raw[key]
                )
                if key in written.raw
                else _compare_content(
                    key,
                    read_utf8(files_dir / stored_path(key)),
                    written.files[key],
                    mode,
                )
            ),
            _compare_permissions(
                key, expected_permissions.get(key), written.permissions.get(key)
            ),
        ):
            if failure:
                failures.append(failure)
    expected_deleted = spec.get("deleted_files", [])
    if expected_deleted != written.deleted:
        failures.append(
            f"deleted files: expected {expected_deleted}, got {written.deleted}"
        )
    return failures


def default_compare_mode(key: str) -> str:
    """How a newly recorded file is compared: YAML, JSON and TOML as data."""
    mode = (
        CompareMode.DATA if key.lower().endswith(DATA_EXTENSIONS) else CompareMode.FULL
    )
    return mode.value  # a plain str: yaml.safe_dump refuses Enum members


def _canonical_data(key: str, text: str) -> Optional[str]:
    """YAML or JSON (JSON is YAML), or TOML for a `.toml` file, as canonical
    JSON text, or None if it does not parse. Placeholders become plain words
    first: `path: {{work}}/a` is not valid YAML (an unquoted `{` starts a
    mapping)."""
    text = _PLACEHOLDER.sub(r"__\1__", text)
    if key.lower().endswith(".toml"):
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return None
    else:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            return None
    return canonical_json(comparable_data(data))


def stored_path(key: str) -> str:
    """Where the file `key` is stored under expected/files/."""
    return "/".join(
        _STORED_GIT_FOLDER if part == ".git" else part for part in key.split("/")
    )


def _key(stored: str) -> str:
    return "/".join(
        ".git" if part == _STORED_GIT_FOLDER else part for part in stored.split("/")
    )


def _recorded_keys(files_dir: Path) -> Set[str]:
    """The files recorded under expected/files/, keyed <folder>/<path>."""
    if not files_dir.is_dir():
        return set()
    return {
        _key(p.relative_to(files_dir).as_posix())
        for p in files_dir.rglob("*")
        if p.is_file() and p.name not in _OS_JUNK
    }


def _compare_content(
    key: str, recorded_text: str, content: str, mode: str
) -> Optional[str]:
    if mode == CompareMode.DATA:
        return _compare_file_data(key, recorded_text, content)
    if mode == CompareMode.FULL:
        if comparable_text(recorded_text) == comparable_text(content):
            return None
        return f"file {key}:\n" + diff(
            recorded_text, content, f"expected/files/{stored_path(key)}"
        )
    return f"file {key}: unknown compare mode {mode!r} in expected.yaml"


def _compare_bytes(key: str, recorded: bytes, actual: bytes) -> Optional[str]:
    if recorded == actual:
        return None
    return f"file {key} (compared as bytes):\n" + diff(
        _bytes_lines(recorded),
        _bytes_lines(actual),
        f"expected/files/{stored_path(key)}",
    )


def _bytes_lines(data: bytes) -> str:
    """`data` one line per line, each shown as a bytes literal, so that line
    endings and encodings are visible."""
    return "\n".join(repr(line) for line in data.splitlines(keepends=True)) or "<empty>"


def _compare_permissions(
    key: str, expected: Optional[str], actual: Optional[str]
) -> Optional[str]:
    if actual is None:
        return None  # not checked: Windows (no permissions collected)
    if expected is None:
        return f"file {key}: no mode recorded in expected.yaml, re-record with --record"
    if expected != actual:
        return f"file {key}: mode expected {expected}, got {actual}"
    return None


def _compare_file_data(key: str, recorded: str, actual: str) -> Optional[str]:
    expected_data, actual_data = (
        _canonical_data(key, recorded),
        _canonical_data(key, actual),
    )
    if expected_data is None:
        return f"file {key}: compared as data, but the recording does not parse"
    if actual_data is None:
        return (
            f"file {key}: compared as data, but the written file does not parse:\n"
            + indent(actual)
        )
    if expected_data == actual_data:
        return None
    return f"file {key} (compared as data):\n" + diff(
        expected_data, actual_data, f"expected/files/{stored_path(key)}"
    )
