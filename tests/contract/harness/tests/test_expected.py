"""Tests of the contract test expected-output comparison (no ggshield involved)."""

from pathlib import Path
from typing import Optional

import pytest
import yaml

from tests.contract.harness import expected, text
from tests.contract.harness.expected_files import WrittenFiles


def _record_json(tmp_path: Path, stdout: str) -> Path:
    expected_dir = tmp_path / "expected"
    expected.record(
        expected_dir, expected.Outputs(exit_code=0, stdout=stdout, stderr="")
    )
    return expected_dir


def _validate(expected_dir: Path, stdout: str) -> list:
    return expected.compare(
        expected_dir, expected.Outputs(exit_code=0, stdout=stdout, stderr="")
    )


@pytest.mark.parametrize("actual", ['{"a": 1.0}', '{"a": true}'])
def test_json_values_of_different_types_do_not_match(
    tmp_path: Path, actual: str
) -> None:
    """
    GIVEN a recorded JSON output {"a": 1}
    WHEN the actual output has the same value with another type
    THEN the comparison fails (Python alone would say 1 == 1.0 == True)
    """
    expected_dir = _record_json(tmp_path, '{"a": 1}')

    assert _validate(expected_dir, actual) != []


def test_json_key_order_and_spacing_do_not_matter(tmp_path: Path) -> None:
    """
    GIVEN a recorded JSON output
    WHEN the actual output has the same data with other key order and spacing
    THEN the comparison passes
    """
    expected_dir = _record_json(tmp_path, '{"a": 1, "b": [true, null]}')

    assert _validate(expected_dir, '{"b":[true,null],"a":1}') == []


def test_non_ascii_output_round_trips(tmp_path: Path) -> None:
    """
    GIVEN text output with characters outside cp1252 (ggshield prints such symbols)
    WHEN it is recorded then validated
    THEN it matches, and the file is UTF-8 with \\n line endings on every OS
    """
    stdout = "✓ No secrets found → 0 incident\n🛡️ done\n"
    expected_dir = tmp_path / "expected"
    expected.record(
        expected_dir, expected.Outputs(exit_code=0, stdout=stdout, stderr="")
    )

    assert (expected_dir / "stdout.txt").read_bytes() == stdout.encode("utf-8")
    assert _validate(expected_dir, stdout) == []


@pytest.mark.parametrize("is_windows", [True, False])
def test_backslashes_read_as_slashes_on_windows_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, is_windows: bool
) -> None:
    """
    GIVEN outputs and written files recorded with / (on Linux or macOS)
    WHEN a run prints and writes \\ instead, as Windows does
    THEN they match on Windows, and each one fails elsewhere
    """
    monkeypatch.setattr(text, "IS_WINDOWS", is_windows)
    expected_dir = tmp_path / "expected"
    expected.record(
        expected_dir,
        expected.Outputs(
            exit_code=0,
            stdout='{"path": "a/b"}',
            stderr="added in .git/hooks/pre-commit\n",
            written=WrittenFiles(
                files={"work/notes.txt": "a/b\n", "work/config.yaml": "path: a/b\n"}
            ),
        ),
    )

    failures = expected.compare(
        expected_dir,
        expected.Outputs(
            exit_code=0,
            # JSON-escaped: a replacement in the JSON text would give a//b
            stdout='{"path": "a\\\\b"}',
            stderr="added in .git\\hooks\\pre-commit\n",
            written=WrittenFiles(
                files={"work/notes.txt": "a\\b\n", "work/config.yaml": "path: a\\b\n"}
            ),
        ),
    )

    if is_windows:
        assert failures == []
    else:
        assert len(failures) == 4


@pytest.mark.parametrize("is_windows", [True, False])
def test_escaped_backslashes_read_as_slashes_on_windows_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, is_windows: bool
) -> None:
    """
    GIVEN a git config file recorded with / (on Linux or macOS)
    WHEN a run writes it on Windows, where git escapes each \\ of a path as \\\\
    THEN it matches on Windows, and fails elsewhere
    """
    monkeypatch.setattr(text, "IS_WINDOWS", is_windows)
    expected_dir = tmp_path / "expected"
    expected.record(
        expected_dir,
        expected.Outputs(
            exit_code=0,
            stdout="",
            stderr="",
            written=WrittenFiles(
                files={"home/.gitconfig": "[core]\n\thooksPath = {{data}}/git-hooks\n"}
            ),
        ),
    )

    failures = expected.compare(
        expected_dir,
        expected.Outputs(
            exit_code=0,
            stdout="",
            stderr="",
            written=WrittenFiles(
                files={
                    "home/.gitconfig": "[core]\n\thooksPath = {{data}}\\\\git-hooks\n"
                }
            ),
        ),
    )

    if is_windows:
        assert failures == []
    else:
        assert len(failures) == 1


@pytest.mark.parametrize(
    "stdout, failure_word",
    [
        ("secret 7dfc7a8***99def9a found", None),
        ("secret 7dfc7a8b97409e216c35 found", "unexpected"),
        ("nothing found", "missing"),
    ],
)
def test_contains_with_absent_words(
    tmp_path: Path, stdout: str, failure_word: str
) -> None:
    """
    GIVEN expected.yaml asking for 7dfc7a8 to appear and the full value to be absent
    WHEN stdout masks the value, shows it in full, or lacks the prefix
    THEN only the masked output passes, and a failure names what went wrong
    """
    expected_dir = tmp_path / "expected"
    expected_dir.mkdir()
    (expected_dir / "expected.yaml").write_text(
        "exit_code: 0\n"
        "stdout:\n"
        "  contains: [7dfc7a8]\n"
        "  absent: [7dfc7a8b97409e216c35]\n"
        "stderr: full\n"
    )

    failures = _validate(expected_dir, stdout)

    if failure_word is None:
        assert failures == []
    else:
        assert len(failures) == 1 and failure_word in failures[0]


def test_empty_absent_list_checks_only_contains(tmp_path: Path) -> None:
    """
    GIVEN expected.yaml with `absent:` left empty, which YAML reads as null
    WHEN the output is compared
    THEN only the `contains` words are checked, without a crash
    """
    expected_dir = tmp_path / "expected"
    expected_dir.mkdir()
    (expected_dir / "expected.yaml").write_text(
        "exit_code: 0\n"
        "stdout:\n"
        "  contains: [found]\n"
        "  absent:\n"
        "stderr: full\n"
    )

    assert _validate(expected_dir, "secret found") == []


def _write_spec(tmp_path: Path, spec: str) -> Path:
    expected_dir = tmp_path / "expected"
    expected_dir.mkdir()
    (expected_dir / "expected.yaml").write_text(spec, encoding="utf-8")
    return expected_dir


@pytest.mark.parametrize(
    ("stderr", "failure"),
    [
        ("2026-12-04 17:49:07 1:2 [D] ggshield.cmd:36 started\n", None),
        ("2026-12-04T17:49:07Z DEBUG ThreadId(01) ggshield: 80: started\n", None),
        ("Debug mode started\n", "missing /(\\[D\\]| DEBUG ThreadId\\()/"),
        ("[D] ggshield.cmd:36\n", "missing 'started'"),
    ],
)
def test_matches_checks_each_regex_with_contains(
    tmp_path: Path, stderr: str, failure: Optional[str]
) -> None:
    """
    GIVEN a stream that must contain a word and match a regex with two forms
    WHEN the output has the word and either form, or misses one of them
    THEN it passes, or the failure names what is missing
    """
    expected_dir = _write_spec(
        tmp_path,
        "exit_code: 0\nstdout: full\nstderr:\n  contains: [started]\n"
        "  matches: ['(\\[D\\]| DEBUG ThreadId\\()']\n",
    )

    failures = expected.compare(
        expected_dir, expected.Outputs(exit_code=0, stdout="", stderr=stderr)
    )

    if failure is None:
        assert failures == []
    else:
        assert len(failures) == 1 and failure in failures[0]


def test_matches_reads_each_line_with_anchors(tmp_path: Path) -> None:
    """
    GIVEN a regex anchored with ^ and $
    WHEN the line it describes is not the first line of the output
    THEN it matches
    """
    expected_dir = _write_spec(
        tmp_path, "exit_code: 0\nstdout: full\nstderr:\n  matches: ['^Usage: .*$']\n"
    )

    failures = expected.compare(
        expected_dir,
        expected.Outputs(exit_code=0, stdout="", stderr="Error: no\nUsage: ggshield\n"),
    )

    assert failures == []


def test_record_keeps_matches(tmp_path: Path) -> None:
    """
    GIVEN an expected.yaml with a hand-written `matches` mode
    WHEN the test is recorded again
    THEN the mode is kept, and no stderr file is written
    """
    expected_dir = _write_spec(
        tmp_path, "exit_code: 1\nstdout: full\nstderr:\n  matches: ['^Usage: ']\n"
    )

    expected.record(
        expected_dir, expected.Outputs(exit_code=0, stdout="", stderr="Usage: x\n")
    )

    spec = expected._load_spec(expected_dir)
    assert spec["stderr"] == {"matches": ["^Usage: "]}
    assert not (expected_dir / "stderr.txt").exists()


@pytest.mark.parametrize(
    "stderr_mode",
    ["  matches: started\n", "  matches: ['(']\n", "  contains: [1]\n"],
)
def test_partial_mode_with_invalid_values_fails(
    tmp_path: Path, stderr_mode: str
) -> None:
    """
    GIVEN a `matches` or `contains` value that is not a list of strings, or a
    regex that is not valid
    WHEN the output is compared
    THEN the comparison fails with an unknown compare mode, without a crash
    """
    expected_dir = _write_spec(
        tmp_path, "exit_code: 0\nstdout: full\nstderr:\n" + stderr_mode
    )

    failures = expected.compare(
        expected_dir, expected.Outputs(exit_code=0, stdout="", stderr="started\n")
    )

    assert len(failures) == 1 and "unknown compare mode" in failures[0]


@pytest.mark.parametrize(("exit_code", "passes"), [(128, True), (3, True), (1, False)])
def test_exit_code_list_accepts_each_code(
    tmp_path: Path, exit_code: int, passes: bool
) -> None:
    """
    GIVEN expected.yaml with a list of exit codes
    WHEN the command exits with one of them, or with another code
    THEN it passes, or the failure names the expected codes
    """
    expected_dir = _write_spec(
        tmp_path, "exit_code: [128, 3]\nstdout: full\nstderr: full\n"
    )

    failures = expected.compare(
        expected_dir, expected.Outputs(exit_code=exit_code, stdout="", stderr="")
    )

    assert failures == ([] if passes else ["exit code: expected [128, 3], got 1"])


@pytest.mark.parametrize(("exit_code", "recorded"), [(3, [128, 3]), (1, 1)])
def test_record_keeps_an_exit_code_list_that_holds_the_code(
    tmp_path: Path, exit_code: int, recorded: object
) -> None:
    """
    GIVEN expected.yaml with a list of exit codes
    WHEN a run is recorded
    THEN the list is kept if it holds the code, and replaced by the code otherwise
    """
    expected_dir = _write_spec(
        tmp_path, "exit_code: [128, 3]\nstdout: full\nstderr: full\n"
    )

    expected.record(
        expected_dir, expected.Outputs(exit_code=exit_code, stdout="", stderr="")
    )

    spec = yaml.safe_load((expected_dir / "expected.yaml").read_text())
    assert spec["exit_code"] == recorded
