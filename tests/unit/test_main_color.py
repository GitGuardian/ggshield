import os
from unittest.mock import Mock, patch

import click
import pytest

from ggshield.__main__ import _set_color, _stdout_is_regular_file


CI_ENV_VARS = [
    "CI",
    "GITLAB_CI",
    "GITHUB_ACTIONS",
    "TRAVIS",
    "JENKINS_HOME",
    "JENKINS_URL",
    "CIRCLECI",
    "BITBUCKET_COMMIT",
    "DRONE",
    "BUILD_BUILDID",
]


@pytest.fixture(autouse=True)
def clean_color_env(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    for env in CI_ENV_VARS:
        monkeypatch.delenv(env, raising=False)


def make_ctx() -> click.Context:
    return click.Context(click.Command("ggshield"))


def test_no_color_disables_color(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("CI", "true")
    ctx = make_ctx()

    _set_color(ctx)

    assert ctx.color is False


def test_empty_no_color_disables_color(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "")
    monkeypatch.setenv("CI", "true")
    ctx = make_ctx()

    _set_color(ctx)

    assert ctx.color is False


def test_ci_enables_color(monkeypatch):
    monkeypatch.setenv("CI", "true")
    ctx = make_ctx()

    with patch("ggshield.__main__._stdout_is_regular_file", return_value=False):
        _set_color(ctx)

    assert ctx.color is True


def test_ci_redirected_to_file_disables_color(monkeypatch):
    monkeypatch.setenv("CI", "true")
    ctx = make_ctx()

    with patch("ggshield.__main__._stdout_is_regular_file", return_value=True):
        _set_color(ctx)

    assert ctx.color is False


def test_no_ci_leaves_color_unset():
    ctx = make_ctx()

    _set_color(ctx)

    assert ctx.color is None


def test_stdout_is_regular_file(tmp_path, monkeypatch):
    output_file = tmp_path / "output.txt"
    with open(output_file, "w") as f:
        monkeypatch.setattr("sys.stdout", f)
        assert _stdout_is_regular_file() is True

    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(write_fd, "w") as pipe:
            monkeypatch.setattr("sys.stdout", pipe)
            assert _stdout_is_regular_file() is False
    finally:
        os.close(read_fd)

    stdout = Mock()
    stdout.fileno.side_effect = ValueError("no fileno")
    monkeypatch.setattr("sys.stdout", stdout)
    assert _stdout_is_regular_file() is False
