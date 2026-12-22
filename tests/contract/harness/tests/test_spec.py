"""Tests of test.yaml validation (no ggshield involved)."""

from pathlib import Path

import pytest
import yaml

from tests.contract.harness import spec


def test_valid_spec_has_no_error() -> None:
    data = {
        "command": ["quota", "--json"],
        "setup": [["git", "init"], ["git", "commit", "--allow-empty", "-m", "x"]],
        "env": {"GITGUARDIAN_TIMEOUT": "5", "GITGUARDIAN_INSTANCE": None},
        "stdin": "{}",
        "record_api": False,
        "cwd": "src/app",
        "program": "git",
        "only_on_windows": "wildcards are expanded on Windows only",
    }

    assert spec.validate(data) == []


def test_posix_setup_steps_are_valid_with_skip_on_windows() -> None:
    """
    GIVEN setup steps running ln, chmod and mkfifo, in a test skipped on Windows
    WHEN the spec is validated
    THEN there is no error, and the test restricts permissions
    """
    data = {
        "command": ["quota"],
        "setup": [["ln", "-s", "a", "b"], ["chmod", "000", "c"], ["mkfifo", "d"]],
        "skip_on_windows": "POSIX file types and permissions",
    }

    assert spec.validate(data) == []
    assert spec.Spec(command=["quota"], setup=data["setup"]).changes_permissions()
    assert not spec.Spec(
        command=["quota"], setup=[["ln", "-s", "a", "b"]]
    ).changes_permissions()


@pytest.mark.parametrize("cwd", [None, "", "."])
def test_cwd_naming_work_itself_is_valid(cwd) -> None:
    """
    GIVEN a cwd that names {{work}} itself (null, empty or ".")
    WHEN the spec is validated
    THEN there is no error
    """
    assert spec.validate({"command": ["quota"], "cwd": cwd}) == []


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (
            {"command": ["quota"], "env": {"GITGUARDIAN_TIMEOUT": 5}},
            "env value for GITGUARDIAN_TIMEOUT must be a string or null, got int 5:"
            " quote it as written in test.yaml",
        ),
        (
            {"command": ["quota"], "env": {"FLAG": True}},
            "env value for FLAG must be a string or null, got bool True:"
            " quote it as written in test.yaml",
        ),
        (
            {"command": ["quota", "--limit", 5]},
            "command argument 2 must be a string, got int 5:"
            " quote it as written in test.yaml",
        ),
        ({"command": ["quota"], "stdin": 12}, "stdin must be a string, got int 12"),
        ({"command": []}, "`command` must be a non-empty list"),
        ({"command": ["quota"], "unknown": 1}, "unknown keys ['unknown']"),
        ({"command": ["quota"], "setup": "git init"}, "`setup` must be a list"),
        (
            {"command": ["quota"], "record_api": "no"},
            "`record_api` must be true or false, got 'no'",
        ),
        ({"command": ["quota"], "setup": [[]]}, "setup step 0 must be a non-empty"),
        (
            {"command": ["quota"], "setup": [["sh", "-c", "git init"]]},
            "setup step 0 must run one of ['chmod', 'docker', 'git', 'ln', 'mkfifo'],"
            " got 'sh'",
        ),
        (
            {"command": ["quota"], "setup": [["docker", "load", "-i", "a.tar"]]},
            "setup runs docker, which needs a daemon: set `requires_docker: true`",
        ),
        (
            {"command": ["quota"], "requires_docker": "yes"},
            "`requires_docker` must be true or false, got 'yes'",
        ),
        (
            {"command": ["quota"], "setup": [["ln", "-s", "a", "b"]]},
            "setup runs ['ln'], which exist on POSIX only: `skip_on_windows`"
            " must give the reason",
        ),
        (
            {"command": ["quota"], "setup": [["git", "commit", "-m", 1]]},
            "setup step 0 argument 3 must be a string, got int 1",
        ),
        ({"command": ["quota"], "cwd": 5}, "cwd must be a string, got int 5"),
        (
            {"command": ["quota"], "cwd": "/src"},
            "`cwd` must be a relative path inside {{work}}, got '/src'",
        ),
        (
            {"command": ["quota"], "cwd": "C:\\src"},
            "`cwd` must be a relative path inside {{work}}, got 'C:\\\\src'",
        ),
        (
            {"command": ["quota"], "cwd": "src/../.."},
            "`cwd` must be a relative path inside {{work}}, got 'src/../..'",
        ),
        (
            {"command": ["push"], "program": "sh"},
            "`program` must be one of ['git'], got 'sh'",
        ),
        (
            {"command": ["push"], "program": ["git"]},
            "`program` must be one of ['git'], got ['git']",
        ),
        (
            {"command": ["quota"], "only_on_windows": True},
            "`only_on_windows` must be the reason, a non-empty string",
        ),
        (
            {"command": ["quota"], "skip_on_windows": ""},
            "`skip_on_windows` must be the reason, a non-empty string",
        ),
        (
            {"command": ["quota"], "skip_on_windows": "a", "only_on_windows": "b"},
            "`skip_on_windows` and `only_on_windows` exclude each other",
        ),
        (
            {"command": ["quota"], "cwd": "{{work}}/src"},
            "`cwd` is relative to {{work}} and takes no placeholder,"
            " got '{{work}}/src'",
        ),
    ],
)
def test_invalid_spec_is_reported(data: dict, message: str) -> None:
    errors = spec.validate(data)

    assert len(errors) == 1
    assert errors[0].startswith(message)


def test_invalid_file_is_reported_with_its_path(tmp_path: Path) -> None:
    """
    GIVEN a test.yaml with an unquoted number in the command
    WHEN it is loaded
    THEN loading fails, and the message starts with the file's path
    """
    path = tmp_path / "test.yaml"
    path.write_text("command: [quota, --limit, 5]\n")

    with pytest.raises(spec.SpecError) as error:
        spec.load(path)

    assert str(error.value).startswith(f"{path}: command argument 2 must be a string")


def test_yaml_octal_is_refused_without_a_wrong_hint() -> None:
    """
    GIVEN a command argument written 0600 without quotes
    WHEN test.yaml is validated
    THEN it is refused (YAML read it as 384), and no "384" is suggested
    """
    data = yaml.safe_load("command: [quota, 0600]")

    assert spec.validate(data) == [
        "command argument 1 must be a string, got int 384:"
        " quote it as written in test.yaml"
    ]


def test_record_api_defaults_to_true(tmp_path: Path) -> None:
    """
    GIVEN a test.yaml without record_api
    WHEN it is loaded
    THEN --record-api records its API calls (record_api is True)
    """
    path = tmp_path / "test.yaml"
    path.write_text("command: [quota]\n")

    assert spec.load(path).record_api is True
