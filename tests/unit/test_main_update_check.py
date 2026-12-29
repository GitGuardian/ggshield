from pathlib import Path
from unittest.mock import Mock, patch

from click.testing import CliRunner

from ggshield.__main__ import cli
from tests.unit.conftest import assert_invoke_ok


@patch("ggshield.__main__._check_for_updates")
def test_no_check_for_updates_before_subcommand(
    check_for_updates_mock: Mock, cli_fs_runner: CliRunner
):
    """
    GIVEN --no-check-for-updates passed before the subcommand
    WHEN the command finishes
    THEN the update check is skipped
    """
    result = cli_fs_runner.invoke(cli, ["--no-check-for-updates", "config", "list"])
    assert_invoke_ok(result)
    check_for_updates_mock.assert_called_once_with(False)


@patch("ggshield.__main__._check_for_updates")
def test_check_for_updates_disabled_in_config(
    check_for_updates_mock: Mock, cli_fs_runner: CliRunner
):
    """
    GIVEN check_for_updates: false in the config file
    WHEN a command finishes without the command-line option
    THEN the update check is skipped
    """
    Path(".gitguardian.yaml").write_text("version: 2\ncheck_for_updates: false\n")
    result = cli_fs_runner.invoke(cli, ["config", "list"])
    assert_invoke_ok(result)
    check_for_updates_mock.assert_called_once_with(False)


@patch("ggshield.__main__._check_for_updates")
def test_check_for_updates_option_overrides_config(
    check_for_updates_mock: Mock, cli_fs_runner: CliRunner
):
    """
    GIVEN check_for_updates: false in the config file
    WHEN --check-for-updates is passed
    THEN the update check runs
    """
    Path(".gitguardian.yaml").write_text("version: 2\ncheck_for_updates: false\n")
    result = cli_fs_runner.invoke(cli, ["--check-for-updates", "config", "list"])
    assert_invoke_ok(result)
    check_for_updates_mock.assert_called_once_with(True)


@patch("ggshield.__main__._check_for_updates")
def test_check_for_updates_enabled_by_default(
    check_for_updates_mock: Mock, cli_fs_runner: CliRunner
):
    """
    GIVEN no config value and no command-line option
    WHEN a command finishes
    THEN the update check runs, as before
    """
    result = cli_fs_runner.invoke(cli, ["config", "list"])
    assert_invoke_ok(result)
    check_for_updates_mock.assert_called_once_with(True)
