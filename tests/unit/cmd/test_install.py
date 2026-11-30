import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Optional
from unittest.mock import Mock, PropertyMock, patch

import pytest
from click import UsageError
from click.testing import CliRunner
from pygitguardian.models import HealthCheckResponse

import ggshield.cmd.install as install_module
from ggshield.__main__ import cli
from ggshield.cmd.install import (
    GGSHIELD_HOOK_VERSION,
    LOCAL_HOOK_PUSH_SNIPPET,
    LOCAL_HOOK_SNIPPET,
    create_hook,
    get_default_global_hook_dir_path,
    hook_is_outdated,
    install_local,
    upgrade_hook,
)
from ggshield.core.config import Config
from ggshield.core.config.token_store import ALLOW_KEYCHAIN_DIALOG_ENV_VAR
from ggshield.core.errors import ExitCode, MissingTokenError
from ggshield.verticals.ai.installation import (
    _is_interactive,
    _warm_hook_credential_store,
)
from tests.repository import Repository
from tests.unit.conftest import assert_invoke_exited_with, assert_invoke_ok


HOME_CONFIG = Mock(spec=Config, instance_name="https://home.example")


SAMPLE_PRE_COMMIT = f"""#!/bin/sh

# ggshield-hook-version: {GGSHIELD_HOOK_VERSION}
ggshield secret scan pre-commit "$@"
"""

SAMPLE_PRE_PUSH = f"""#!/bin/sh

# ggshield-hook-version: {GGSHIELD_HOOK_VERSION}
ggshield secret scan pre-push "$@"
"""


class TestInstallLocal:
    def test_local_exist_is_dir(self, cli_fs_runner):
        os.system("git init")
        hook_path = Path(".git/hooks/pre-commit")
        hook_path.mkdir()

        result = cli_fs_runner.invoke(cli, ["install", "-m", "local"])
        assert_invoke_exited_with(result, ExitCode.USAGE_ERROR)
        assert result.exception
        assert f"Error: {hook_path} is a directory" in result.output

    def test_local_exist_not_force(self, cli_fs_runner):
        os.system("git init")
        hook_path = Path(".git/hooks/pre-commit")
        hook_path.write_text("pre-commit file")

        result = cli_fs_runner.invoke(cli, ["install", "-m", "local"])
        assert_invoke_exited_with(result, ExitCode.UNEXPECTED_ERROR)
        assert result.exception
        assert f"Error: {hook_path} already exists." in result.output

    def test_local_exist_force(self, cli_fs_runner):
        os.system("git init")
        hook_path = Path(".git/hooks/pre-commit")
        hook_path.write_text("pre-commit file")

        result = cli_fs_runner.invoke(cli, ["install", "-f", "-m", "local"])
        assert_invoke_ok(result)
        assert f"pre-commit successfully added in {hook_path}" in result.output

    @patch("ggshield.cmd.install.check_git_dir")
    def test_precommit_install(
        self,
        check_dir_mock: Mock,
        cli_fs_runner: CliRunner,
    ):
        """
        GIVEN None
        WHEN the command is run
        THEN it should create a pre-commit git hook script
        """

        result = cli_fs_runner.invoke(
            cli,
            ["install", "-m", "local"],
        )
        hook_path = Path(".git/hooks/pre-commit")
        hook_str = hook_path.read_text()
        assert hook_str == SAMPLE_PRE_COMMIT

        assert f"pre-commit successfully added in {hook_path}\n" in result.output
        assert_invoke_ok(result)

    @pytest.mark.parametrize("hook_type", ["pre-push", "pre-commit"])
    @patch("ggshield.cmd.install.check_git_dir")
    def test_install_exists(
        self,
        check_dir_mock: Mock,
        hook_type: str,
        cli_fs_runner: CliRunner,
    ):
        """
        GIVEN a hook that already exists
        WHEN the command is run without --force or --append
        THEN it should error
        """
        hook_path = Path(".git/hooks") / hook_type
        hook_path.parent.mkdir(parents=True)
        hook_path.write_text("#!/bin/bash\nsample-command\n")

        result = cli_fs_runner.invoke(
            cli,
            ["install", "-m", "local", "-t", hook_type],
        )

        assert (
            "already exists. Use --force to override or --append to add to current script\n"
            in result.output
        )
        assert_invoke_exited_with(result, ExitCode.UNEXPECTED_ERROR)

    @pytest.mark.parametrize("hook_type", ["pre-push", "pre-commit"])
    @patch("ggshield.cmd.install.check_git_dir")
    def test_install_exists_force(
        self,
        check_dir_mock: Mock,
        hook_type: str,
        cli_fs_runner: CliRunner,
    ):
        """
        GIVEN a hook that already exists
        WHEN the command is run with --force
        THEN it should return 0 and install the hook
        """
        hook_path = Path(".git/hooks") / hook_type
        hook_path.parent.mkdir(parents=True)
        hook_path.write_text("#!/bin/bash\nsample-command\n")

        result = cli_fs_runner.invoke(
            cli,
            ["install", "-m", "local", "-t", hook_type, "--force"],
        )

        assert f"{hook_type} successfully added in {hook_path}\n" in result.output
        assert_invoke_ok(result)

    @pytest.mark.parametrize("hook_type", ["pre-push", "pre-commit"])
    @patch("ggshield.cmd.install.check_git_dir")
    def test_install_exists_append(
        self,
        check_dir_mock: Mock,
        hook_type: str,
        cli_fs_runner: CliRunner,
    ):
        """
        GIVEN a hook that already exists
        WHEN the command is run with --append
        THEN it should return 0 and append the hook to the existing one
        """
        hook_path = Path(".git/hooks") / hook_type
        hook_path.parent.mkdir(parents=True)
        hook_path.write_text("#!/bin/bash\nsample-command\n")

        result = cli_fs_runner.invoke(
            cli,
            ["install", "-m", "local", "-t", hook_type, "--append"],
        )
        hook_str = hook_path.read_text()
        assert "sample-command" in hook_str
        assert "ggshield secret scan" in hook_str

        assert f"{hook_type} successfully added in {hook_path}\n" in result.output
        assert_invoke_ok(result)

    @patch("ggshield.cmd.install.check_git_dir")
    def test_prepush_install(
        self,
        check_dir_mock: Mock,
        cli_fs_runner: CliRunner,
    ):
        """
        GIVEN None
        WHEN the command is run
        THEN it should create a pre-push git hook script
        """

        result = cli_fs_runner.invoke(
            cli,
            ["install", "-m", "local", "-t", "pre-push"],
        )
        hook_path = Path(".git/hooks/pre-push")
        hook_str = hook_path.read_text()
        assert hook_str == SAMPLE_PRE_PUSH

        assert f"pre-push successfully added in {hook_path}\n" in result.output
        assert_invoke_ok(result)

    @patch("ggshield.cmd.install.check_git_dir")
    @patch("ggshield.cmd.install.git")
    def test_install_local_detects_husky(
        self,
        git_mock: Mock,
        check_dir_mock: Mock,
        cli_fs_runner: CliRunner,
    ):
        """
        GIVEN a repository configured with Husky (.husky/_ directory as hooks path)
        WHEN install_local is called
        THEN it should create the hook in .husky/pre-commit instead of .git/hooks
        """
        husky_dir = Path(".husky")
        husky_hooks_dir = husky_dir / "_"
        husky_hooks_dir.mkdir(parents=True)

        # Mock git to return .husky/_ as the local hooks path
        git_mock.return_value = ".husky/_"

        return_code = install_local(hook_type="pre-commit", force=False, append=False)

        assert return_code == 0

        # Hook should be in .husky/pre-commit, not .husky/_/pre-commit
        husky_hook = husky_dir / "pre-commit"
        assert husky_hook.is_file()
        assert 'ggshield secret scan pre-commit "$@"' in husky_hook.read_text()

        # Hook should NOT be in .git/hooks/pre-commit
        default_hook = Path(".git/hooks/pre-commit")
        assert not default_hook.exists()

    def test_install_local_from_subdir_targets_repo_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """
        GIVEN a repository, invoked from one of its subdirectories
        WHEN install_local is called
        THEN the hook lands in the repository root's .git/hooks
        (GitGuardian/ggshield#989: it used to be created under <subdir>/.git/hooks)
        """
        repo = Repository.create(tmp_path / "repo")
        subdir = repo.path / "subdir"
        subdir.mkdir()
        monkeypatch.chdir(subdir)

        return_code = install_local(hook_type="pre-commit", force=False, append=False)

        assert return_code == 0
        assert (repo.path / ".git/hooks/pre-commit").is_file()
        assert not (subdir / ".git").exists()

    def test_get_local_hook_dir_path_unchanged_at_repo_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """
        GIVEN no core.hooksPath configured, invoked from the repository root
        WHEN get_local_hook_dir_path is called
        THEN the default relative path is kept as-is (no behavior change at root)
        """
        from ggshield.cmd.install import get_local_hook_dir_path

        repo = Repository.create(tmp_path / "repo")
        monkeypatch.chdir(repo.path)

        assert get_local_hook_dir_path() == Path(".git/hooks")

    def test_get_local_hook_dir_path_resolves_default_against_repo_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """
        GIVEN no core.hooksPath configured, invoked from a subdirectory
        WHEN get_local_hook_dir_path is called
        THEN it resolves .git/hooks against the repository root, not the CWD
        """
        from ggshield.cmd.install import get_local_hook_dir_path

        repo = Repository.create(tmp_path / "repo")
        deep = repo.path / "nested" / "deeper"
        deep.mkdir(parents=True)
        monkeypatch.chdir(deep)

        assert get_local_hook_dir_path() == repo.path / ".git" / "hooks"

    def test_get_local_hook_dir_path_resolves_relative_hookspath_against_repo_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """
        GIVEN a relative core.hooksPath, invoked from a subdirectory
        WHEN get_local_hook_dir_path is called
        THEN the configured path is resolved against the repository root,
        the way git itself interprets a relative core.hooksPath
        """
        from ggshield.cmd.install import get_local_hook_dir_path

        repo = Repository.create(tmp_path / "repo")
        repo.git("config", "core.hooksPath", "custom-hooks")
        subdir = repo.path / "subdir"
        subdir.mkdir()
        monkeypatch.chdir(subdir)

        assert get_local_hook_dir_path() == repo.path / "custom-hooks"

    def test_get_local_hook_dir_path_absolute_hookspath_unchanged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """
        GIVEN an absolute core.hooksPath, invoked from a subdirectory
        WHEN get_local_hook_dir_path is called
        THEN the absolute path is used as-is
        """
        from ggshield.cmd.install import get_local_hook_dir_path

        repo = Repository.create(tmp_path / "repo")
        absolute = tmp_path / "shared-hooks"
        repo.git("config", "core.hooksPath", str(absolute))
        subdir = repo.path / "subdir"
        subdir.mkdir()
        monkeypatch.chdir(subdir)

        assert get_local_hook_dir_path() == absolute


@pytest.fixture()
def custom_global_git_config_path(tmp_path, monkeypatch):
    config_path = tmp_path / "global-git-config"
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config_path))
    yield config_path


class TestInstallGlobal:
    """
    These tests use the cli_runner fixture and not the cli_fs_runner one. The reason for
    this is they execute git commands and git commands are not run in the fake
    filesystem created by cli_fs_runner so the fake filesystem is useless here.
    """

    def test_global_exist_is_dir(
        self, cli_runner: CliRunner, custom_global_git_config_path: Path
    ):
        global_pre_commit_hook_path = get_default_global_hook_dir_path() / "pre-commit"
        global_pre_commit_hook_path.mkdir(parents=True)

        result = cli_runner.invoke(cli, ["install", "-m", "global"])
        assert_invoke_exited_with(result, ExitCode.USAGE_ERROR)
        assert result.exception

    def test_global_not_exist(self, cli_runner, custom_global_git_config_path: Path):
        global_pre_commit_hook_path = get_default_global_hook_dir_path() / "pre-commit"
        assert not global_pre_commit_hook_path.exists()

        result = cli_runner.invoke(cli, ["install", "-m", "global"])
        assert global_pre_commit_hook_path.is_file()
        assert_invoke_ok(result)
        assert (
            f"pre-commit successfully added in {global_pre_commit_hook_path}"
            in result.output
        )

    def test_install_custom_global_hook_dir(
        self, cli_runner: CliRunner, tmp_path: Path, custom_global_git_config_path: Path
    ):
        """
        GIVEN an existing global git config
        AND a custom value for core.hooksPath in the global git config
        WHEN `install -m global` is called
        THEN it installs the hook in the custom core.hooksPath dir
        """
        custom_hooks_dir = tmp_path / "custom-hooks-dir"
        custom_pre_commit_path = custom_hooks_dir / "pre-commit"
        custom_global_git_config_path.write_text(
            f"[core]\nhooksPath = {custom_hooks_dir.as_posix()}\n", encoding="utf-8"
        )

        result = cli_runner.invoke(cli, ["install", "-m", "global"])
        assert_invoke_ok(result)
        assert custom_pre_commit_path.is_file()
        assert (
            f"pre-commit successfully added in {custom_pre_commit_path}"
            in result.output
        )

    @pytest.mark.parametrize("hook_type", ["pre-push", "pre-commit"])
    def test_install_global(
        self,
        hook_type: str,
        cli_runner: CliRunner,
        custom_global_git_config_path: Path,
    ):
        """
        GIVEN None
        WHEN the command is run
        THEN it should create a pre-push git hook script in the global path
        """

        result = cli_runner.invoke(
            cli,
            ["install", "-m", "global", "-t", hook_type],
        )

        hook_path = get_default_global_hook_dir_path() / hook_type
        hook_str = hook_path.read_text()
        assert (
            f"_ggshield_local_hook=$(git rev-parse --git-common-dir)/hooks/{hook_type}"
            in hook_str
        )
        assert f"ggshield secret scan {hook_type}" in hook_str

        assert f"{hook_type} successfully added in {hook_path}\n" in result.output
        assert_invoke_ok(result)

    def test_global_exist_not_force(
        self, cli_runner: CliRunner, custom_global_git_config_path: Path
    ):
        """
        GIVEN a global hook dir with an exising pre-commit script
        WHEN install is called
        THEN it fails
        """
        hook_path = get_default_global_hook_dir_path() / "pre-commit"
        hook_path.parent.mkdir(parents=True, exist_ok=True)
        hook_path.write_text("pre-commit file")
        assert hook_path.is_file()

        result = cli_runner.invoke(cli, ["install", "-m", "global"])
        assert_invoke_exited_with(result, ExitCode.UNEXPECTED_ERROR)
        assert result.exception
        assert f"Error: {hook_path} already exists." in result.output

    def test_global_exist_force(
        self, cli_runner: CliRunner, custom_global_git_config_path: Path
    ):
        """
        GIVEN a global hook dir with an exising pre-commit script
        WHEN install is called with -f
        THEN it ignores the fact that the pre-commit script exists and succeeds
        """
        hook_path = get_default_global_hook_dir_path() / "pre-commit"
        hook_path.parent.mkdir(parents=True, exist_ok=True)
        hook_path.write_text("pre-commit file")
        assert hook_path.is_file()

        result = cli_runner.invoke(cli, ["install", "-m", "global", "-f"])
        assert_invoke_ok(result)
        assert f"pre-commit successfully added in {hook_path}" in result.output


class TestInstallAIHook:
    @patch("ggshield.verticals.ai.installation._is_interactive", return_value=False)
    def test_install_ai_hook_is_deprecated(
        self, interactive_mock: Mock, cli_fs_runner: CliRunner
    ):
        """Installing an AI hook per assistant warns it is deprecated."""
        result = cli_fs_runner.invoke(
            cli, ["install", "-m", "local", "-t", "claude-code"]
        )
        assert_invoke_ok(result)
        assert "deprecated" in result.output
        assert "machine setup" in result.output

    @patch("ggshield.cmd.install.check_git_dir")
    def test_install_git_hook_is_not_deprecated(
        self, check_dir_mock: Mock, cli_fs_runner: CliRunner
    ):
        """Installing a git hook is not deprecated and must not warn."""
        result = cli_fs_runner.invoke(
            cli, ["install", "-m", "local", "-t", "pre-commit"]
        )
        assert_invoke_ok(result)
        assert "deprecated" not in result.output

    @patch("ggshield.verticals.ai.installation._is_interactive", return_value=True)
    @patch("ggshield.verticals.ai.installation.create_client_from_config")
    def test_install_auth_preflight_success(
        self, create_client_mock: Mock, interactive_mock: Mock, cli_fs_runner: CliRunner
    ):
        """
        GIVEN a working authentication and an interactive install
        WHEN installing an AI agent hook
        THEN the hooks are installed and the preflight reports the hook is ready
        """
        create_client_mock.return_value.health_check.return_value = Mock(
            spec=HealthCheckResponse, status_code=200
        )

        result = cli_fs_runner.invoke(
            cli, ["install", "-m", "local", "-t", "claude-code"]
        )
        assert_invoke_ok(result)
        assert Path(".claude/settings.json").is_file()
        assert "ggshield can authenticate with GitGuardian" in result.output
        assert "ggshield machine doctor --verify <agent>" in result.output

    @patch("ggshield.verticals.ai.installation._is_interactive", return_value=True)
    @patch(
        "ggshield.verticals.ai.installation.create_client_from_config",
        side_effect=MissingTokenError(instance="https://dashboard.gitguardian.com"),
    )
    def test_install_auth_preflight_failure_warns(
        self, create_client_mock: Mock, interactive_mock: Mock, cli_fs_runner: CliRunner
    ):
        """
        GIVEN a broken authentication (no token, unreadable keyring...)
        WHEN installing an AI agent hook interactively
        THEN the hooks are still installed but the user is warned the hook
        cannot scan yet
        """
        result = cli_fs_runner.invoke(
            cli, ["install", "-m", "local", "-t", "claude-code"]
        )
        assert_invoke_ok(result)
        assert Path(".claude/settings.json").is_file()
        assert "will NOT scan anything" in result.output
        assert "ggshield auth login" in result.output

    @patch("ggshield.verticals.ai.installation._is_interactive", return_value=False)
    @patch("ggshield.verticals.ai.installation.create_client_from_config")
    def test_install_auth_preflight_skipped_when_non_interactive(
        self, create_client_mock: Mock, interactive_mock: Mock, cli_fs_runner: CliRunner
    ):
        """
        GIVEN a non-interactive install (CI, automated fleet/MDM provisioning)
        WHEN installing an AI agent hook
        THEN the hooks are installed but the auth preflight is skipped, so no
        credential-store access is triggered
        """
        result = cli_fs_runner.invoke(
            cli, ["install", "-m", "local", "-t", "claude-code"]
        )
        assert_invoke_ok(result)
        assert Path(".claude/settings.json").is_file()
        create_client_mock.assert_not_called()
        assert "can authenticate" not in result.output
        assert "--verify" not in result.output

    @patch("ggshield.verticals.ai.installation._is_interactive", return_value=True)
    @patch("ggshield.verticals.ai.installation.create_client_from_config")
    def test_install_auth_preflight_unhealthy_warns(
        self, create_client_mock: Mock, interactive_mock: Mock, cli_fs_runner: CliRunner
    ):
        """
        GIVEN reachable authentication but an unhealthy GitGuardian instance
        WHEN installing an AI agent hook interactively
        THEN the user is warned the hook cannot scan yet
        """
        create_client_mock.return_value.health_check.return_value = Mock(
            spec=HealthCheckResponse, status_code=503, detail="service unavailable"
        )

        result = cli_fs_runner.invoke(
            cli, ["install", "-m", "local", "-t", "claude-code"]
        )
        assert_invoke_ok(result)
        assert "will NOT scan anything" in result.output

    def test_is_interactive_reflects_stdout_tty(self):
        """_is_interactive mirrors whether stdout is a terminal."""
        with patch("ggshield.verticals.ai.installation.sys.stdout") as stdout:
            stdout.isatty.return_value = True
            assert _is_interactive() is True
            stdout.isatty.return_value = False
            assert _is_interactive() is False


class TestHookCredentialStoreWarmUp:
    """The hook binary must be the one that asks for credential-store access."""

    @pytest.fixture()
    def bundle(self, monkeypatch):
        """A frozen macOS bundle whose hook is the Rust dispatcher."""
        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", "/opt/gitguardian/ggshield-py")
        monkeypatch.setattr(
            "ggshield.verticals.ai.installation.hook_executable",
            lambda: "/opt/gitguardian/ggshield",
        )

    @patch("ggshield.verticals.ai.installation._is_interactive", return_value=True)
    @patch("ggshield.verticals.ai.installation.create_client_from_config")
    @patch("ggshield.verticals.ai.installation._warm_hook_credential_store")
    def test_warms_up_when_interactive(
        self,
        warm_up_mock: Mock,
        create_client_mock: Mock,
        interactive_mock: Mock,
        cli_fs_runner: CliRunner,
    ):
        """
        GIVEN an interactive install
        WHEN the auth preflight runs
        THEN the hook binary is warmed up too, while the user can answer a dialog
        """
        create_client_mock.return_value.health_check.return_value = Mock(
            spec=HealthCheckResponse, status_code=200
        )

        result = cli_fs_runner.invoke(
            cli, ["install", "-m", "local", "-t", "claude-code"]
        )

        assert_invoke_ok(result)
        warm_up_mock.assert_called_once()

    @patch("ggshield.verticals.ai.installation._is_interactive", return_value=False)
    @patch("ggshield.verticals.ai.installation._warm_hook_credential_store")
    def test_no_warm_up_when_non_interactive(
        self, warm_up_mock: Mock, interactive_mock: Mock, cli_fs_runner: CliRunner
    ):
        """
        GIVEN a non-interactive install (CI, MDM provisioning)
        WHEN the hooks are installed
        THEN nothing asks the credential store, so no dialog nobody can answer
        """
        result = cli_fs_runner.invoke(
            cli, ["install", "-m", "local", "-t", "claude-code"]
        )

        assert_invoke_ok(result)
        warm_up_mock.assert_not_called()

    @patch("ggshield.verticals.ai.installation.subprocess.run")
    def test_runs_the_hook_binary_on_a_hook_event(self, run_mock: Mock, bundle):
        """
        GIVEN a standalone bundle, where the hook is a distinct code identity
        WHEN the warm-up runs
        THEN that binary reads the token, on the hook's own code path
        """
        _warm_hook_credential_store(HOME_CONFIG)

        run_mock.assert_called_once()
        args, kwargs = run_mock.call_args
        assert args[0] == ["/opt/gitguardian/ggshield", "secret", "scan", "ai-hook"]
        assert json.loads(kwargs["input"])["hook_event_name"] == "UserPromptSubmit"
        assert kwargs["timeout"] > 0

    @patch("ggshield.verticals.ai.installation.subprocess.run")
    def test_the_warm_up_runs_outside_the_repository(
        self, run_mock: Mock, bundle, monkeypatch
    ):
        """
        GIVEN setup run from a repository
        WHEN the warm-up runs the hook
        THEN the hook runs from another directory, without loading a .env, for the
             instance setup resolved: the repository cannot choose where the token goes
        """
        monkeypatch.delenv("GITGUARDIAN_DONT_LOAD_ENV", raising=False)

        _warm_hook_credential_store(HOME_CONFIG)

        kwargs = run_mock.call_args.kwargs
        assert Path(kwargs["cwd"]).resolve() != Path.cwd().resolve()
        assert kwargs["env"]["GITGUARDIAN_DONT_LOAD_ENV"] == "1"
        assert kwargs["env"]["GITGUARDIAN_INSTANCE"] == "https://home.example"

    @patch("ggshield.verticals.ai.installation.subprocess.run")
    def test_the_warm_up_allows_the_keychain_dialog(
        self, run_mock: Mock, bundle, monkeypatch
    ):
        """
        GIVEN a setup run with its stderr redirected to a file
        WHEN the warm-up runs the hook
        THEN the hook is told to allow the Keychain dialog, and its output is
             captured instead of printed in the setup terminal
        """
        monkeypatch.delenv(ALLOW_KEYCHAIN_DIALOG_ENV_VAR, raising=False)

        _warm_hook_credential_store(HOME_CONFIG)

        kwargs = run_mock.call_args.kwargs
        assert kwargs["env"][ALLOW_KEYCHAIN_DIALOG_ENV_VAR] == "1"
        assert kwargs["capture_output"] is True
        assert ALLOW_KEYCHAIN_DIALOG_ENV_VAR not in os.environ

    @pytest.mark.parametrize("platform", ["linux", "win32"])
    @patch("ggshield.verticals.ai.installation.subprocess.run")
    def test_no_warm_up_outside_macos(
        self, run_mock: Mock, platform: str, bundle, monkeypatch
    ):
        """
        GIVEN a platform whose credential store does not grant per binary
        WHEN the warm-up runs
        THEN nothing is spawned: the trip buys nothing there
        """
        monkeypatch.setattr(sys, "platform", platform)

        _warm_hook_credential_store(HOME_CONFIG)

        run_mock.assert_not_called()

    @patch("ggshield.verticals.ai.installation.subprocess.run")
    def test_no_warm_up_without_a_separate_hook_binary(
        self, run_mock: Mock, monkeypatch
    ):
        """
        GIVEN a pip/pipx/Homebrew install, where the hook is this interpreter
        WHEN the warm-up runs
        THEN nothing is spawned: the reading identity has already been granted
        """
        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.delattr(sys, "frozen", raising=False)

        _warm_hook_credential_store(HOME_CONFIG)

        run_mock.assert_not_called()

    @pytest.mark.parametrize(
        "failure",
        [
            FileNotFoundError("no hook binary here"),
            subprocess.TimeoutExpired(cmd="ggshield", timeout=60),
        ],
    )
    @patch("ggshield.verticals.ai.installation.subprocess.run")
    def test_a_broken_warm_up_is_swallowed(
        self, run_mock: Mock, failure: Exception, bundle
    ):
        """
        GIVEN a hook binary that is missing, or a dialog left unanswered
        WHEN the warm-up runs
        THEN the failure is swallowed: a best-effort grant must not fail setup
        """
        run_mock.side_effect = failure

        _warm_hook_credential_store(HOME_CONFIG)

    @patch("ggshield.verticals.ai.installation.subprocess.run")
    def test_an_invalid_instance_does_not_stop_setup(self, run_mock: Mock, bundle):
        """
        GIVEN an instance URL that ggshield rejects
        WHEN the warm-up runs
        THEN it is skipped: the health check has already warned about the URL
        """
        config = Mock(spec=Config)
        type(config).instance_name = PropertyMock(side_effect=UsageError("bad URL"))

        _warm_hook_credential_store(config)

        run_mock.assert_not_called()


@pytest.fixture()
def custom_system_paths(tmp_path, monkeypatch):
    """Redirect git's system config + ggshield's system data dir to temp locations,
    so system-scope hooks can be tested without root or touching /etc."""
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", str(tmp_path / "system-git-config"))
    monkeypatch.setenv("GG_SYSTEM_DATA_DIR", str(tmp_path / "system-data"))
    yield


class TestInstallSystem:
    """`install_system` installs git hooks machine-wide (used by `machine setup` as root)."""

    def test_writes_hook_and_system_hookspath(self, custom_system_paths):
        from ggshield.cmd.install import (
            get_default_system_hook_dir_path,
            install_system,
        )

        assert install_system("pre-commit", force=False, append=False) == 0
        hook_path = get_default_system_hook_dir_path() / "pre-commit"
        assert hook_path.is_file()
        hook_str = hook_path.read_text()
        assert (
            "_ggshield_local_hook=$(git rev-parse --git-common-dir)/hooks/pre-commit"
            in hook_str
        )
        assert "ggshield secret scan pre-commit" in hook_str

        out = subprocess.check_output(
            ["git", "config", "--system", "--get", "core.hooksPath"], text=True
        ).strip()
        assert out == str(get_default_system_hook_dir_path())

    def test_honors_existing_system_hookspath(self, tmp_path, custom_system_paths):
        from ggshield.cmd.install import install_system

        custom = tmp_path / "shared-hooks"
        subprocess.run(
            ["git", "config", "--system", "core.hooksPath", str(custom)], check=True
        )
        assert install_system("pre-push", force=False, append=False) == 0
        assert (custom / "pre-push").is_file()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file mode bits")
    def test_hook_is_world_readable(self, custom_system_paths):
        from ggshield.cmd.install import (
            get_default_system_hook_dir_path,
            install_system,
        )

        install_system("pre-commit", force=False, append=False)
        hook_dir = get_default_system_hook_dir_path()
        assert stat.S_IMODE((hook_dir / "pre-commit").stat().st_mode) == 0o755
        assert stat.S_IMODE(hook_dir.stat().st_mode) == 0o755


class TestSystemDataDir:
    def test_env_override(self, tmp_path, monkeypatch):
        from ggshield.core.dirs import get_system_data_dir

        monkeypatch.setenv("GG_SYSTEM_DATA_DIR", str(tmp_path))
        assert get_system_data_dir() == tmp_path

    def test_default_is_fixed_machine_wide_dir(self, monkeypatch):
        from ggshield.core.dirs import get_system_data_dir

        monkeypatch.delenv("GG_SYSTEM_DATA_DIR", raising=False)
        assert get_system_data_dir().name == "ggshield"


@pytest.mark.skipif(
    sys.platform == "win32", reason="the global hook is a POSIX /bin/sh script"
)
class TestLocalHookSnippet:
    """Behavior of ``LOCAL_HOOK_SNIPPET``, the code the global/system hook injects
    to run the repository's own hook.

    Regression coverage for the worktree bug: in a linked worktree ``.git`` is a
    file, not a directory, so resolving the local hook through a hardcoded
    ``.git/hooks/<type>`` path silently skipped it. The snippet resolves the path
    with ``git rev-parse --git-common-dir`` instead.
    """

    @staticmethod
    def _repo_with_local_hook(tmp_path: Path) -> "tuple[Repository, Path]":
        """Create a committed repo with a repo-local pre-commit hook that records
        when it runs; return the repo and the hook's sentinel path."""
        repo = Repository.create(tmp_path / "repo")
        repo.create_commit()
        sentinel = tmp_path / "local-hook-ran"
        hook = repo.path / ".git" / "hooks" / "pre-commit"
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text(f'#!/bin/sh\ntouch "{sentinel}"\n')
        hook.chmod(0o755)
        return repo, sentinel

    @staticmethod
    def _run_snippet(run_dir: Path, script: Path) -> "subprocess.CompletedProcess[str]":
        """Run the snippet from ``run_dir`` the way the global hook would."""
        script.write_text(
            "#!/bin/sh\n" + LOCAL_HOOK_SNIPPET.format(hook_type="pre-commit")
        )
        script.chmod(0o755)
        return subprocess.run(
            [str(script)], cwd=run_dir, capture_output=True, text=True
        )

    def test_runs_local_hook_in_main_worktree(self, tmp_path):
        """
        GIVEN a repository whose .git/hooks/pre-commit exists
        WHEN the global hook snippet runs from the repository root
        THEN the local hook is invoked
        """
        repo, sentinel = self._repo_with_local_hook(tmp_path)

        result = self._run_snippet(repo.path, tmp_path / "snippet.sh")

        assert result.returncode == 0, result.stderr
        assert sentinel.exists()

    def test_runs_local_hook_in_linked_worktree(self, tmp_path):
        """
        GIVEN a linked worktree, where .git is a file pointer rather than a directory
        WHEN the global hook snippet runs from the worktree root
        THEN the local hook, shared through the common git dir, is still invoked
        """
        repo, sentinel = self._repo_with_local_hook(tmp_path)

        worktree = tmp_path / "worktree"
        repo.git("worktree", "add", worktree, "-b", "feature")
        assert (worktree / ".git").is_file()  # precondition the fix depends on

        result = self._run_snippet(worktree, tmp_path / "snippet.sh")

        assert result.returncode == 0, result.stderr
        assert sentinel.exists()


class TestHooksPathShadow:
    BASE = "ggshield.cmd.install"

    def test_configured_hook_dir_path_returns_value(self):
        from ggshield.cmd.install import get_configured_hook_dir_path

        # Pin _get_repo_root to None so the value is returned verbatim (no
        # relative-path resolution); on Windows "/some/hooks" is not absolute and
        # would otherwise be resolved against the repo root.
        with patch(f"{self.BASE}.git", return_value="/some/hooks"), patch(
            f"{self.BASE}._get_repo_root", return_value=None
        ):
            assert get_configured_hook_dir_path() == Path("/some/hooks")

    def test_configured_hook_dir_path_none_when_unset(self):
        from ggshield.cmd.install import get_configured_hook_dir_path

        with patch(
            f"{self.BASE}.git",
            side_effect=subprocess.CalledProcessError(1, "git"),
        ):
            assert get_configured_hook_dir_path() is None

    def test_is_ggshield_hook_dir_true(self, tmp_path):
        from ggshield.cmd.install import is_ggshield_hook_dir

        (tmp_path / "pre-commit").write_text(
            "#!/bin/sh\nggshield secret scan pre-commit\n"
        )
        assert is_ggshield_hook_dir(tmp_path) is True

    def test_is_ggshield_hook_dir_false_for_foreign(self, tmp_path):
        from ggshield.cmd.install import is_ggshield_hook_dir

        (tmp_path / "pre-commit").write_text("#!/bin/sh\nother-tool\n")
        assert is_ggshield_hook_dir(tmp_path) is False

    def test_shadow_none_when_no_override(self):
        from ggshield.cmd.install import get_shadowing_hooks_path

        with patch(f"{self.BASE}.get_configured_hook_dir_path", return_value=None):
            assert get_shadowing_hooks_path() is None

    def test_shadow_none_when_effective_is_ggshield(self, tmp_path):
        from ggshield.cmd.install import get_shadowing_hooks_path

        (tmp_path / "pre-commit").write_text(
            "#!/bin/sh\nggshield secret scan pre-commit\n"
        )
        with patch(f"{self.BASE}.get_configured_hook_dir_path", return_value=tmp_path):
            assert get_shadowing_hooks_path() is None

    def test_shadow_returns_path_when_foreign(self, tmp_path):
        from ggshield.cmd.install import get_shadowing_hooks_path

        husky = tmp_path / ".husky" / "_"
        husky.mkdir(parents=True)
        with patch(f"{self.BASE}.get_configured_hook_dir_path", return_value=husky):
            assert get_shadowing_hooks_path() == husky

    def test_configured_hook_dir_path_none_on_any_git_error(self):
        from ggshield.cmd.install import get_configured_hook_dir_path
        from ggshield.utils.git_shell import GitCommandTimeoutExpired

        with patch(f"{self.BASE}.git", side_effect=GitCommandTimeoutExpired("boom")):
            assert get_configured_hook_dir_path() is None

    def test_configured_hook_dir_path_resolves_relative_against_repo_root(
        self, tmp_path
    ):
        from ggshield.cmd.install import get_configured_hook_dir_path

        with patch(f"{self.BASE}.git", return_value=".husky/_"), patch(
            f"{self.BASE}._get_repo_root", return_value=tmp_path
        ):
            assert get_configured_hook_dir_path() == tmp_path / ".husky" / "_"

    def test_configured_hook_dir_path_relative_unchanged_without_repo_root(self):
        from ggshield.cmd.install import get_configured_hook_dir_path

        with patch(f"{self.BASE}.git", return_value=".husky/_"), patch(
            f"{self.BASE}._get_repo_root", return_value=None
        ):
            assert get_configured_hook_dir_path() == Path(".husky/_")

    def test_is_ggshield_hook_dir_true_for_husky_parent(self, tmp_path):
        from ggshield.cmd.install import is_ggshield_hook_dir

        husky = tmp_path / ".husky"
        wrappers = husky / "_"
        wrappers.mkdir(parents=True)
        # Husky's `_` wrapper does not run ggshield directly...
        (wrappers / "pre-commit").write_text("#!/bin/sh\n. ../pre-commit\n")
        # ...but the user hook ggshield writes into the parent does.
        (husky / "pre-commit").write_text(
            "#!/bin/sh\nggshield secret scan pre-commit\n"
        )
        assert is_ggshield_hook_dir(wrappers) is True

    def test_is_ggshield_hook_dir_false_for_husky_without_ggshield(self, tmp_path):
        from ggshield.cmd.install import is_ggshield_hook_dir

        husky = tmp_path / ".husky"
        wrappers = husky / "_"
        wrappers.mkdir(parents=True)
        (wrappers / "pre-commit").write_text("#!/bin/sh\n. ../pre-commit\n")
        (husky / "pre-commit").write_text("#!/bin/sh\nnpx lint-staged\n")
        assert is_ggshield_hook_dir(wrappers) is False

    def test_hook_invokes_ggshield(self, tmp_path):
        from ggshield.cmd.install import hook_invokes_ggshield

        ours = tmp_path / "pre-commit"
        ours.write_text("#!/bin/sh\nggshield secret scan pre-commit\n")
        assert hook_invokes_ggshield(ours) is True
        assert hook_invokes_ggshield(tmp_path / "pre-push") is False

    def test_hook_invokes_ggshield_false_on_oserror(self, tmp_path):
        from ggshield.cmd.install import hook_invokes_ggshield

        ours = tmp_path / "pre-commit"
        ours.write_text("#!/bin/sh\nggshield secret scan pre-commit\n")
        # An unreadable file (permissions, race, special file) must not crash the
        # caller — `errors="ignore"` only covers decoding, not the read itself.
        with patch.object(Path, "read_text", side_effect=OSError("denied")):
            assert hook_invokes_ggshield(ours) is False


class TestStaleHookRepair:
    """A hook carrying the ggshield marker is not necessarily current: everything
    installed before the version stamp existed runs the pre-worktree-fix template."""

    LEGACY_BASH = """#!/bin/sh


if [[ -f .git/hooks/pre-commit ]]; then
    if ! .git/hooks/pre-commit $@; then
        echo 'Local pre-commit hook failed, please see output above'
        exit 1
    fi
fi

ggshield secret scan pre-commit "$@"
"""

    # The generated block on its own, to append after content that has no final
    # newline -- the shape that made the separator load-bearing.
    LEGACY_SH_BLOCK = """
if [ -f .git/hooks/pre-commit ]; then
    if ! .git/hooks/pre-commit "$@"; then
        echo 'Local pre-commit hook failed, please see output above'
        exit 1
    fi
fi

ggshield secret scan pre-commit "$@"
"""

    @staticmethod
    def _assert_parses(hook: Path) -> None:
        """The repaired script must still be valid shell."""
        if sys.platform == "win32":
            return  # no POSIX sh to parse with; the text assertions still ran
        result = subprocess.run(["sh", "-n", str(hook)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr

    LEGACY_SH = """#!/bin/sh

if [ -f .git/hooks/pre-commit ]; then
    if ! .git/hooks/pre-commit "$@"; then
        echo 'Local pre-commit hook failed, please see output above'
        exit 1
    fi
fi

ggshield secret scan pre-commit "$@"
"""

    @pytest.mark.parametrize("content", [LEGACY_BASH, LEGACY_SH])
    def test_legacy_hook_is_outdated_and_repaired(self, tmp_path, content):
        hook = tmp_path / "pre-commit"
        hook.write_text(content)

        assert hook_is_outdated(hook) is True
        assert upgrade_hook(hook, "pre-commit") is True

        repaired = hook.read_text()
        assert f"# ggshield-hook-version: {GGSHIELD_HOOK_VERSION}" in repaired
        assert "git rev-parse --git-common-dir" in repaired
        assert ".git/hooks/pre-commit" not in repaired
        assert hook_is_outdated(hook) is False

    def test_current_snippet_without_stamp_is_repaired(self, tmp_path):
        """1.53.x hooks already resolve worktrees but predate the stamp."""
        hook = tmp_path / "pre-commit"
        hook.write_text(
            "#!/bin/sh\n"
            + LOCAL_HOOK_SNIPPET.format(hook_type="pre-commit")
            + '\nggshield secret scan pre-commit "$@"\n'
        )

        assert hook_is_outdated(hook) is True
        assert upgrade_hook(hook, "pre-commit") is True
        assert hook_is_outdated(hook) is False

    def test_appended_user_lines_survive_the_repair(self, tmp_path):
        hook = tmp_path / "pre-commit"
        hook.write_text(
            "#!/bin/sh\nmy-own-linter\n"
            + self.LEGACY_SH[len("#!/bin/sh") :]
            + "trailing-tool\n"
        )

        assert upgrade_hook(hook, "pre-commit") is True

        repaired = hook.read_text()
        assert "my-own-linter\n" in repaired
        assert "trailing-tool\n" in repaired

    def test_repair_keeps_the_line_before_the_block_intact(self, tmp_path):
        """The block it replaces opened on a newline that doubled as the separator.
        Dropping it welds the stamp onto whatever command came before, and under
        `set -e` the hook then dies before it ever scans."""
        hook = tmp_path / "pre-commit"
        hook.write_text("#!/bin/sh\nset -e\nrun-my-linter" + self.LEGACY_SH_BLOCK)

        assert upgrade_hook(hook, "pre-commit") is True

        assert "run-my-linter\n" in hook.read_text()
        assert "run-my-linter#" not in hook.read_text()
        self._assert_parses(hook)

    def test_hand_edited_hook_is_left_untouched(self, tmp_path):
        hook = tmp_path / "pre-commit"
        hook.write_text(
            "#!/bin/sh\nggshield secret scan pre-commit --banlist-detector foo\n"
        )

        assert hook_is_outdated(hook) is True
        assert upgrade_hook(hook, "pre-commit") is False
        assert hook.read_text().endswith("--banlist-detector foo\n")

    def test_freshly_installed_hook_is_current(self, cli_fs_runner, tmp_path):
        with patch(
            "ggshield.cmd.install.get_global_hook_dir_path", return_value=tmp_path
        ):
            assert_invoke_ok(cli_fs_runner.invoke(cli, ["install", "-m", "global"]))
        assert hook_is_outdated(tmp_path / "pre-commit") is False


class TestAppendSeparator:
    def test_append_install_keeps_the_last_line_intact(self, tmp_path):
        """`install --append` onto a file with no final newline must not weld the
        generated block onto the last command."""
        hook_dir = tmp_path / "hooks"
        hook_dir.mkdir()
        (hook_dir / "pre-commit").write_text("#!/bin/sh\nset -e\nrun-my-linter")

        assert (
            create_hook(
                hook_dir_path=hook_dir,
                force=False,
                local_hook_support=True,
                hook_type="pre-commit",
                append=True,
            )
            == 0
        )

        content = (hook_dir / "pre-commit").read_text()
        assert "run-my-linter\n" in content
        assert "run-my-linter#" not in content
        TestStaleHookRepair._assert_parses(hook_dir / "pre-commit")


class TestInstallWithoutGit:
    @patch("ggshield.verticals.ai.installation._is_interactive", return_value=False)
    def test_ai_hook_type_does_not_need_git(
        self, _interactive: Mock, no_git, cli_fs_runner: CliRunner
    ):
        """
        GIVEN git cannot be found
        WHEN an AI coding assistant hook is installed
        THEN the command succeeds
        """
        result = cli_fs_runner.invoke(
            cli, ["install", "-m", "local", "-t", "claude-code"]
        )
        assert_invoke_ok(result)
        assert Path(".claude/settings.json").is_file()


@pytest.mark.skipif(
    sys.platform == "win32", reason="the global hook is a POSIX /bin/sh script"
)
class TestGlobalPrePushStdinReplay:
    """The global pre-push hook replays git's stdin to both the local hook and ggshield."""

    REFS = (
        "refs/heads/main 1111111111111111111111111111111111111111 "
        "refs/heads/main 2222222222222222222222222222222222222222\n"
    )

    @staticmethod
    def _fake_ggshield(bin_dir: Path, stdin_path: Path) -> Path:
        """A stand-in for the ggshield executable that records what it reads."""
        bin_dir.mkdir(parents=True, exist_ok=True)
        script = bin_dir / "ggshield"
        script.write_text(f'#!/bin/sh\ncat > "{stdin_path}"\n')
        script.chmod(0o755)
        return script

    @staticmethod
    def _local_push_hook(repo: Repository, stdin_path: Path) -> None:
        """A repository pre-push hook that drains its stdin, as real hook managers do."""
        hook = repo.path / ".git" / "hooks" / "pre-push"
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text(f'#!/bin/sh\ncat > "{stdin_path}"\n')
        hook.chmod(0o755)

    @staticmethod
    def _run_hook(hook: Path, run_dir: Path, stdin: str, bin_dir: Path, **kwargs):
        env = dict(os.environ)
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        return subprocess.run(
            [str(hook)],
            cwd=run_dir,
            input=stdin,
            capture_output=True,
            text=True,
            env=env,
            **kwargs,
        )

    def _install_global_push_hook(self, tmp_path: Path) -> Path:
        hook_dir = tmp_path / "ggshield-hooks"
        assert (
            create_hook(
                hook_dir,
                force=True,
                local_hook_support=True,
                hook_type="pre-push",
                append=False,
            )
            == 0
        )
        return hook_dir / "pre-push"

    def test_ggshield_receives_the_pushed_refs_after_the_local_hook(self, tmp_path):
        """
        GIVEN a repository whose own pre-push hook reads stdin
        WHEN the global ggshield pre-push hook runs
        THEN both the local hook and ggshield receive the pushed refs
        """
        repo = Repository.create(tmp_path / "repo")
        repo.create_commit()
        local_stdin = tmp_path / "local-stdin"
        ggshield_stdin = tmp_path / "ggshield-stdin"
        self._local_push_hook(repo, local_stdin)
        self._fake_ggshield(tmp_path / "bin", ggshield_stdin)
        hook = self._install_global_push_hook(tmp_path)

        result = self._run_hook(hook, repo.path, self.REFS, tmp_path / "bin")

        assert result.returncode == 0, result.stderr
        assert local_stdin.read_text() == self.REFS
        assert ggshield_stdin.read_text() == self.REFS

    def test_every_pushed_ref_survives_to_ggshield(self, tmp_path):
        """
        GIVEN a push of two branches at once
        WHEN the global ggshield pre-push hook runs
        THEN both ref lines reach ggshield
        """
        repo = Repository.create(tmp_path / "repo")
        repo.create_commit()
        ggshield_stdin = tmp_path / "ggshield-stdin"
        self._fake_ggshield(tmp_path / "bin", ggshield_stdin)
        hook = self._install_global_push_hook(tmp_path)
        two_refs = self.REFS + self.REFS.replace("main", "feature")

        result = self._run_hook(hook, repo.path, two_refs, tmp_path / "bin")

        assert result.returncode == 0, result.stderr
        assert ggshield_stdin.read_text().count("refs/heads/") == 4

    def test_ggshield_receives_the_refs_without_a_local_hook(self, tmp_path):
        """
        GIVEN a repository with no pre-push hook of its own
        WHEN the global ggshield pre-push hook runs
        THEN ggshield still receives the pushed refs
        """
        repo = Repository.create(tmp_path / "repo")
        repo.create_commit()
        ggshield_stdin = tmp_path / "ggshield-stdin"
        self._fake_ggshield(tmp_path / "bin", ggshield_stdin)
        hook = self._install_global_push_hook(tmp_path)

        result = self._run_hook(hook, repo.path, self.REFS, tmp_path / "bin")

        assert result.returncode == 0, result.stderr
        assert ggshield_stdin.read_text() == self.REFS

    def test_local_hook_failure_stops_the_push(self, tmp_path):
        """
        GIVEN a repository pre-push hook that fails
        WHEN the global ggshield pre-push hook runs
        THEN the push is rejected and ggshield is never run
        """
        repo = Repository.create(tmp_path / "repo")
        repo.create_commit()
        ggshield_stdin = tmp_path / "ggshield-stdin"
        local_hook = repo.path / ".git" / "hooks" / "pre-push"
        local_hook.parent.mkdir(parents=True, exist_ok=True)
        local_hook.write_text("#!/bin/sh\ncat > /dev/null\nexit 1\n")
        local_hook.chmod(0o755)
        self._fake_ggshield(tmp_path / "bin", ggshield_stdin)
        hook = self._install_global_push_hook(tmp_path)

        result = self._run_hook(hook, repo.path, self.REFS, tmp_path / "bin")

        assert result.returncode == 1
        assert "Local pre-push hook failed" in result.stdout
        assert not ggshield_stdin.exists()

    def test_pre_commit_body_never_reads_stdin(self, tmp_path):
        """
        GIVEN the global pre-commit hook body
        WHEN it is rendered
        THEN it does not consume stdin, which git does not provide for pre-commit
        """
        hook_dir = tmp_path / "ggshield-hooks"
        create_hook(
            hook_dir,
            force=True,
            local_hook_support=True,
            hook_type="pre-commit",
            append=False,
        )
        body = (hook_dir / "pre-commit").read_text()

        assert "_ggshield_stdin" not in body


class TestHookUpgradeToVersion2:
    """A v1 hook must be repaired in place, with a single stamp left behind."""

    def _v1_hook(self, hook_type: str) -> str:
        return (
            "#!/bin/sh\n"
            "\n# ggshield-hook-version: 1\n"
            + LOCAL_HOOK_SNIPPET.format(hook_type=hook_type)
            + "\n"
            + f'ggshield secret scan {hook_type} "$@"\n'
        )

    def test_upgrades_a_v1_pre_push_hook(self, tmp_path):
        """
        GIVEN a stamped v1 pre-push hook
        WHEN it is upgraded
        THEN it carries the new body and exactly one stamp
        """
        hook = tmp_path / "pre-push"
        hook.write_text(self._v1_hook("pre-push"))

        assert upgrade_hook(hook, "pre-push") is True

        text = hook.read_text()
        assert text.count("# ggshield-hook-version:") == 1
        assert f"# ggshield-hook-version: {GGSHIELD_HOOK_VERSION}" in text
        assert "_ggshield_stdin" in text
        assert hook_is_outdated(hook) is False

    def test_upgrades_a_v1_pre_commit_hook(self, tmp_path):
        """
        GIVEN a stamped v1 pre-commit hook
        WHEN it is upgraded
        THEN it carries the new body and exactly one stamp
        """
        hook = tmp_path / "pre-commit"
        hook.write_text(self._v1_hook("pre-commit"))

        assert upgrade_hook(hook, "pre-commit") is True

        text = hook.read_text()
        assert text.count("# ggshield-hook-version:") == 1
        assert f"# ggshield-hook-version: {GGSHIELD_HOOK_VERSION}" in text
        assert hook_is_outdated(hook) is False


class TestHookUpgradeHistory:
    """Every body ggshield has shipped must be repairable, once, leaving one stamp."""

    # Bodies as the released versions wrote them, without the stamp they added later.
    OLDEST_BODY = """
if [[ -f .git/hooks/{hook_type} ]]; then
    if ! .git/hooks/{hook_type} $@; then
        echo 'Local {hook_type} hook failed, please see output above'
        exit 1
    fi
fi
"""

    def _hook(self, hook_type: str, body: str, version: Optional[int]) -> str:
        stamp = f"\n# ggshield-hook-version: {version}\n" if version else ""
        return (
            f"#!/bin/sh\n{stamp}{body}\n" + f'ggshield secret scan {hook_type} "$@"\n'
        )

    def test_upgrades_the_oldest_template(self, tmp_path):
        """
        GIVEN a hook from the bash-only template, stamped v1
        WHEN it is upgraded
        THEN the body is replaced and a single stamp remains
        """
        hook = tmp_path / "pre-commit"
        hook.write_text(
            self._hook("pre-commit", self.OLDEST_BODY.format(hook_type="pre-commit"), 1)
        )

        assert upgrade_hook(hook, "pre-commit") is True

        text = hook.read_text()
        assert text.count("# ggshield-hook-version:") == 1
        assert "[[ -f .git/hooks" not in text
        assert hook_is_outdated(hook) is False

    def test_upgrades_a_hook_without_a_stamp(self, tmp_path):
        """
        GIVEN a hook written before the stamp existed
        WHEN it is upgraded
        THEN it gains the current body and stamp
        """
        hook = tmp_path / "pre-push"
        hook.write_text(
            self._hook(
                "pre-push", LOCAL_HOOK_SNIPPET.format(hook_type="pre-push"), None
            )
        )

        assert upgrade_hook(hook, "pre-push") is True

        text = hook.read_text()
        assert text.count("# ggshield-hook-version:") == 1
        assert "_ggshield_stdin" in text
        assert hook_is_outdated(hook) is False

    def test_upgrades_a_stamped_hook_from_the_next_bump(self, tmp_path, monkeypatch):
        """
        GIVEN the replay hook this version ships, stamped by the version after it
        WHEN the version is bumped again and the hook is repaired
        THEN the replay body is recognized instead of being read as hand-edited
        """
        hook = tmp_path / "pre-push"
        hook.write_text(
            "#!/bin/sh\n\n# ggshield-hook-version: 2\n"
            + LOCAL_HOOK_PUSH_SNIPPET.format(hook_type="pre-push")
        )
        monkeypatch.setattr(install_module, "GGSHIELD_HOOK_VERSION", 3)

        assert hook_is_outdated(hook) is True
        assert upgrade_hook(hook, "pre-push") is True

        text = hook.read_text()
        assert text.count("# ggshield-hook-version:") == 1
        assert "# ggshield-hook-version: 3" in text
        assert hook_is_outdated(hook) is False

    def test_repeated_upgrade_leaves_one_stamp(self, tmp_path):
        """
        GIVEN a hook already repaired by this version
        WHEN a repair runs again over it
        THEN no second stamp or body is added
        """
        hook = tmp_path / "pre-commit"
        hook.write_text(
            self._hook(
                "pre-commit", LOCAL_HOOK_SNIPPET.format(hook_type="pre-commit"), 1
            )
        )
        assert upgrade_hook(hook, "pre-commit") is True
        upgraded = hook.read_text()

        upgrade_hook(hook, "pre-commit")

        assert hook.read_text() == upgraded
        assert hook.read_text().count("# ggshield-hook-version:") == 1

    def test_keeps_the_lines_around_a_repaired_block(self, tmp_path):
        """
        GIVEN an `install --append` hook with the user's own lines around ours
        WHEN it is upgraded
        THEN only the ggshield block changes
        """
        hook = tmp_path / "pre-commit"
        before = "#!/bin/sh\necho before\n"
        after = "echo after\n"
        body = LOCAL_HOOK_SNIPPET.format(hook_type="pre-commit")
        hook.write_text(
            before
            + "\n# ggshield-hook-version: 1\n"
            + body
            + "\n"
            + 'ggshield secret scan pre-commit "$@"\n'
            + after
        )

        assert upgrade_hook(hook, "pre-commit") is True

        text = hook.read_text()
        assert text.startswith(before)
        assert text.endswith(after)
        assert hook_is_outdated(hook) is False

    def test_leaves_a_hand_edited_hook_alone(self, tmp_path):
        """
        GIVEN a hook whose ggshield block was edited by hand
        WHEN a repair is attempted
        THEN nothing is written
        """
        hook = tmp_path / "pre-commit"
        original = (
            "#!/bin/sh\n\n# ggshield-hook-version: 1\n"
            "ggshield secret scan pre-commit --custom-flag\n"
        )
        hook.write_text(original)

        assert upgrade_hook(hook, "pre-commit") is False
        assert hook.read_text() == original
