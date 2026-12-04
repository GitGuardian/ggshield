"""Tests of the contract test expected-output comparison (no ggshield involved)."""

from pathlib import Path

import pytest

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
