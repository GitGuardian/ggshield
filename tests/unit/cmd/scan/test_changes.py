from pathlib import Path
from unittest.mock import Mock, patch

from click.testing import CliRunner

from ggshield.__main__ import cli
from ggshield.core.errors import ExitCode
from ggshield.utils.os import cd
from tests.repository import Repository
from tests.unit.conftest import assert_invoke_ok


@patch("ggshield.cmd.secret.scan.changes.scan_commit_range")
def test_changes_scans_new_commits_and_staged_changes(
    scan_commit_range_mock: Mock, tmp_path: Path, cli_fs_runner: CliRunner
):
    """
    GIVEN a clone with a commit that is not on the default branch of its remote
    AND a staged change
    WHEN `secret scan changes` runs
    THEN it scans the new commit and the staged change
    """
    remote_repo = Repository.create(tmp_path / "remote")
    remote_repo.create_commit("initial commit")
    local_repo = Repository.clone(remote_repo.path, tmp_path / "local")
    local_repo.create_branch("topic")
    new_sha = local_repo.create_commit("new commit")
    (local_repo.path / "staged.txt").write_text("staged content")
    local_repo.add("staged.txt")
    scan_commit_range_mock.return_value = ExitCode.SUCCESS

    with cd(str(local_repo.path)):
        result = cli_fs_runner.invoke(cli, ["secret", "scan", "changes"])

    assert_invoke_ok(result)
    scan_commit_range_mock.assert_called_once()
    _, kwargs = scan_commit_range_mock.call_args
    assert kwargs["commit_list"] == [new_sha]
    assert kwargs.get("include_staged") is True
