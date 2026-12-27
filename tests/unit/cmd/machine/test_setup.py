import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
import requests
from click.testing import CliRunner
from pygitguardian.models import HealthCheckResponse

from ggshield.__main__ import cli
from ggshield.cmd.install import _hook_body, hook_is_outdated
from ggshield.core.errors import APIKeyCheckError
from ggshield.core.plugin.client import (
    PluginAPIError,
    PluginCatalog,
    PluginInfo,
    PluginsNotEnabledError,
)
from ggshield.core.plugin.installer import InstalledPlugin
from ggshield.utils import os as gg_os
from ggshield.verticals.ai.installation import (
    SetupSummary,
    install_all_agent_hooks,
    install_hooks,
    select_agents,
)
from ggshield.verticals.honeytoken.targets import Target
from tests.unit.conftest import assert_invoke_ok


@pytest.fixture(autouse=True)
def no_endpoint_registration(monkeypatch):
    monkeypatch.setenv("GGSHIELD_NO_ENDPOINT_REGISTRATION", "1")


AGENTS_PATH = "ggshield.verticals.ai.installation.AGENTS"


def _current_hook(hook_type: str) -> str:
    """A global hook exactly as the current ggshield renders it."""
    return "#!/bin/sh" + _hook_body(hook_type, local_hook_support=True)


def _legacy_hook(hook_type: str) -> str:
    """A global hook as ggshield 1.52 and earlier rendered it: no version stamp, and
    a local-hook path that a linked worktree never matches."""
    return f"""#!/bin/sh

if [ -f .git/hooks/{hook_type} ]; then
    if ! .git/hooks/{hook_type} "$@"; then
        echo 'Local {hook_type} hook failed, please see output above'
        exit 1
    fi
fi

ggshield secret scan {hook_type} "$@"
"""


def fake_root(monkeypatch, module: str, targets) -> Mock:
    """Run `module` as root over `targets`, with a real fork but a privilege drop that
    only points GG_USER_HOME_DIR at the user's home. Returns the mock that looks up
    each forked user's credentials."""
    monkeypatch.setattr(f"{module}.is_root", lambda: True)
    monkeypatch.setattr(f"{module}.resolve_targets", lambda user, user_dir: targets)
    monkeypatch.delenv("VIBE_HOME", raising=False)
    credentials = Mock(return_value=("someone", 0, []))
    monkeypatch.setattr(gg_os, "_user_credentials", credentials)
    monkeypatch.setattr(
        gg_os,
        "_become_user",
        lambda uid, name, gid, groups, home: os.environ.__setitem__(
            "GG_USER_HOME_DIR", str(home)
        ),
    )
    return credentials


def _hook_file(home: Path, agent_dir: str, name: str) -> str:
    path = home / agent_dir / name
    return path.read_text() if path.exists() else ""


def _raise(error: Exception):
    raise error


def _live_hook_binary(monkeypatch, tmp_path: Path) -> None:
    """Point the hook at an existing binary: one that does not exist reads back as
    a dead hook, which is what happens to sys.argv[0] under pytest-xdist."""
    binary = tmp_path / "bin" / "ggshield"
    binary.parent.mkdir()
    binary.touch(mode=0o755)
    monkeypatch.setattr(
        "ggshield.verticals.ai.installation.hook_executable", lambda: str(binary)
    )


class _FakeAgent:
    """Minimal stand-in for an Agent, controlling only what setup needs."""

    def __init__(self, name: str, present: bool):
        self.name = name
        self.display_name = name.replace("-", " ").title()
        self._present = present

    def is_present(self) -> bool:
        return self._present


class TestSelectAgents:
    def test_defaults_to_detected_agents(self):
        fakes = {
            "a": _FakeAgent("a", True),
            "b": _FakeAgent("b", False),
            "c": _FakeAgent("c", True),
        }
        with patch.dict(AGENTS_PATH, fakes, clear=True):
            selected = select_agents(only=(), exclude=())
        assert {agent.name for agent in selected} == {"a", "c"}

    def test_only_overrides_presence_detection(self):
        fakes = {"a": _FakeAgent("a", False), "b": _FakeAgent("b", False)}
        with patch.dict(AGENTS_PATH, fakes, clear=True):
            selected = select_agents(only=("a",), exclude=())
        assert [agent.name for agent in selected] == ["a"]

    def test_exclude_drops_from_detected(self):
        fakes = {"a": _FakeAgent("a", True), "b": _FakeAgent("b", True)}
        with patch.dict(AGENTS_PATH, fakes, clear=True):
            selected = select_agents(only=(), exclude=("b",))
        assert {agent.name for agent in selected} == {"a"}


class TestInstallAllAgentHooks:
    @patch("ggshield.verticals.ai.installation.install_hooks", return_value=0)
    def test_configures_every_detected_agent(self, mock_install):
        fakes = {"a": _FakeAgent("a", True), "b": _FakeAgent("b", True)}
        with patch.dict(AGENTS_PATH, fakes, clear=True):
            summary = install_all_agent_hooks()
        assert summary == SetupSummary(configured=2, failed=0)
        assert mock_install.call_count == 2

    @patch("ggshield.verticals.ai.installation.install_hooks", return_value=0)
    def test_no_detected_agents_does_nothing(self, mock_install):
        fakes = {"a": _FakeAgent("a", False)}
        with patch.dict(AGENTS_PATH, fakes, clear=True):
            summary = install_all_agent_hooks()
        assert summary == SetupSummary(configured=0, failed=0)
        mock_install.assert_not_called()

    @patch("ggshield.verticals.ai.installation.install_hooks", return_value=1)
    def test_counts_failures(self, mock_install):
        fakes = {"a": _FakeAgent("a", True)}
        with patch.dict(AGENTS_PATH, fakes, clear=True):
            summary = install_all_agent_hooks(only=("a",))
        assert summary == SetupSummary(configured=0, failed=1)

    def test_reports_the_hook_read_back_from_configured_agents_only(self):
        """
        GIVEN three agents: one configured, one whose install fails, and one whose
            settings cannot be read back
        WHEN setup installs their hooks
        THEN only the first one is reported, with the status read from its settings
        """
        fakes = {name: _FakeAgent(name, True) for name in ("a", "b", "c")}
        read_back = {"a": (True, "/bin/ggshield secret scan ai-hook")}
        with patch.dict(AGENTS_PATH, fakes, clear=True), patch(
            "ggshield.verticals.ai.installation.install_hooks",
            side_effect=lambda name, **kwargs: int(name == "b"),
        ), patch(
            "ggshield.verticals.ai.installation.are_hooks_installed_globally",
            side_effect=lambda name: read_back[name],
        ):
            summary = install_all_agent_hooks()
        assert summary == SetupSummary(
            configured=2,
            failed=1,
            agents=[
                {
                    "name": "a",
                    "hooks_installed": True,
                    "hooks_command": "/bin/ggshield secret scan ai-hook",
                }
            ],
        )


class TestMachineSetupCommand:
    @patch("ggshield.cmd.machine.setup.check_ai_hook_authentication")
    @patch("ggshield.cmd.machine.setup.install_all_agent_hooks")
    def test_runs_auth_preflight_when_configured(
        self, mock_install, mock_preflight, cli_fs_runner: CliRunner
    ):
        mock_install.return_value = SetupSummary(configured=2, failed=0)

        result = cli_fs_runner.invoke(
            cli,
            ["machine", "setup", "--no-git-hooks", "--no-honeytokens", "--no-plugins"],
        )

        assert_invoke_ok(result)
        mock_install.assert_called_once_with(
            only=(), exclude=(), failure_policy="allow"
        )
        mock_preflight.assert_called_once()

    @patch("ggshield.cmd.machine.setup.check_ai_hook_authentication")
    @patch("ggshield.cmd.machine.setup.install_all_agent_hooks")
    def test_skips_preflight_when_nothing_configured(
        self, mock_install, mock_preflight, cli_fs_runner: CliRunner
    ):
        mock_install.return_value = SetupSummary(configured=0, failed=0)

        result = cli_fs_runner.invoke(
            cli,
            ["machine", "setup", "--no-git-hooks", "--no-honeytokens", "--no-plugins"],
        )

        assert_invoke_ok(result)
        mock_preflight.assert_not_called()

    @patch("ggshield.cmd.machine.setup.check_ai_hook_authentication")
    @patch("ggshield.cmd.machine.setup.install_all_agent_hooks")
    def test_passes_agents_through(
        self, mock_install, mock_preflight, cli_fs_runner: CliRunner
    ):
        mock_install.return_value = SetupSummary(configured=1, failed=0)

        result = cli_fs_runner.invoke(
            cli,
            [
                "machine",
                "setup",
                "--no-git-hooks",
                "--no-honeytokens",
                "--no-plugins",
                "--agent",
                "claude-code",
            ],
        )

        assert_invoke_ok(result)
        mock_install.assert_called_once_with(
            only=("claude-code",), exclude=(), failure_policy="allow"
        )

    @patch("ggshield.cmd.machine.setup.check_ai_hook_authentication")
    @patch("ggshield.cmd.machine.setup.install_all_agent_hooks")
    def test_failure_returns_nonzero_and_skips_preflight(
        self, mock_install, mock_preflight, cli_fs_runner: CliRunner
    ):
        mock_install.return_value = SetupSummary(configured=1, failed=1)

        result = cli_fs_runner.invoke(
            cli,
            ["machine", "setup", "--no-git-hooks", "--no-honeytokens", "--no-plugins"],
        )

        assert result.exit_code == 1
        mock_preflight.assert_not_called()

    @patch("ggshield.cmd.machine.setup._warm_notifier")
    @patch("ggshield.verticals.ai.installation.create_client_from_config")
    @patch("ggshield.verticals.ai.installation._is_interactive", return_value=True)
    @patch("ggshield.cmd.machine.setup.install_all_agent_hooks")
    def test_a_broken_hook_binary_does_not_fail_setup(
        self,
        mock_install,
        mock_interactive,
        mock_client,
        mock_notifier,
        cli_fs_runner: CliRunner,
        monkeypatch,
    ):
        """
        GIVEN an interactive setup whose hook binary cannot be run at all
        WHEN the credential-store warm-up spawns it
        THEN setup still succeeds: the grant is best effort
        """
        mock_install.return_value = SetupSummary(configured=1, failed=0)
        mock_client.return_value.health_check.return_value = Mock(
            spec=HealthCheckResponse, status_code=200
        )
        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", "/opt/gitguardian/ggshield-py")
        monkeypatch.setattr(
            "ggshield.verticals.ai.installation.hook_executable",
            lambda: "/opt/gitguardian/ggshield",
        )
        # Only the warm-up spawn fails; git and the rest of setup run for real.
        real_run = subprocess.run
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda args, **kwargs: (
                _raise(FileNotFoundError("no hook binary here"))
                if args[0] == "/opt/gitguardian/ggshield"
                else real_run(args, **kwargs)
            ),
        )

        result = cli_fs_runner.invoke(
            cli,
            ["machine", "setup", "--no-git-hooks", "--no-honeytokens", "--no-plugins"],
        )

        assert_invoke_ok(result)

    def test_agent_flag_reports_only_that_agent(
        self, monkeypatch, tmp_path, cli_fs_runner: CliRunner
    ):
        """
        GIVEN a user with Codex and Cursor set up
        WHEN setup runs with --agent cursor
        THEN the registration carries Cursor only, under the user's name, so the
            dashboard leaves Codex as it was
        """
        monkeypatch.setenv("GG_USER_HOME_DIR", str(tmp_path))
        (tmp_path / ".codex").mkdir()
        (tmp_path / ".cursor").mkdir()
        monkeypatch.setattr("ggshield.cmd.machine.setup._get_username", lambda: "dev")
        monkeypatch.setattr("ggshield.cmd.machine.setup.is_root", lambda: False)
        _live_hook_binary(monkeypatch, tmp_path)

        with patch("ggshield.cmd.machine.setup.register_endpoint") as register:
            register.return_value = "registered 1 user(s)"
            result = cli_fs_runner.invoke(
                cli,
                [
                    "machine",
                    "setup",
                    "--no-git-hooks",
                    "--no-honeytokens",
                    "--no-plugins",
                    "--agent",
                    "cursor",
                ],
            )

        assert_invoke_ok(result)
        reports = register.call_args.args[1]
        assert list(reports) == ["dev"]
        assert [agent["name"] for agent in reports["dev"]] == ["cursor"]
        assert reports["dev"][0]["hooks_installed"] is True
        assert reports["dev"][0]["hooks_command"].endswith("secret scan ai-hook")

    def test_agent_and_exclude_agent_are_mutually_exclusive(
        self, cli_fs_runner: CliRunner
    ):
        result = cli_fs_runner.invoke(
            cli,
            [
                "machine",
                "setup",
                "--no-plugins",
                "--agent",
                "cursor",
                "--exclude-agent",
                "codex",
            ],
        )
        assert result.exit_code != 0
        assert "cannot be used together" in result.output

    def test_setup_appears_in_machine_help(self, cli_fs_runner: CliRunner):
        result = cli_fs_runner.invoke(cli, ["machine", "--help"])
        assert_invoke_ok(result)
        assert "setup" in result.output


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the root fan-out forks")
class TestMachineSetupAsRoot:
    """As root, `machine setup` configures the AI hook in each user's home."""

    SETUP = "ggshield.cmd.machine.setup"
    ARGS = [
        "machine",
        "setup",
        "--no-git-hooks",
        "--no-honeytokens",
        "--no-plugins",
    ]

    def _users(self, tmp_path, *names):
        me = os.getuid()
        return [
            Target(username=name, home=tmp_path / name, uid=me + 1 + i)
            for i, name in enumerate(names)
        ]

    @patch("ggshield.cmd.machine.setup.check_ai_hook_authentication")
    def test_each_user_gets_their_own_agents(
        self,
        mock_preflight,
        monkeypatch,
        tmp_path,
        codex_requirements_path,
        cli_fs_runner: CliRunner,
    ):
        alice, bob = self._users(tmp_path, "alice", "bob")
        (alice.home / ".claude").mkdir(parents=True)
        (bob.home / ".codex").mkdir(parents=True)
        credentials = fake_root(monkeypatch, self.SETUP, [alice, bob])
        _live_hook_binary(monkeypatch, tmp_path)

        result = cli_fs_runner.invoke(cli, self.ARGS)

        assert_invoke_ok(result)
        assert "secret scan ai-hook" in _hook_file(
            alice.home, ".claude", "settings.json"
        )
        assert not (alice.home / ".codex").exists()
        # Bob's Codex runs the one managed hook, which needs no copy of its own.
        assert "secret scan ai-hook" in codex_requirements_path.read_text()
        assert not (bob.home / ".codex" / "hooks.json").exists()
        assert not (bob.home / ".claude").exists()
        assert [c.args[0] for c in credentials.call_args_list] == [alice.uid, bob.uid]
        # The preflight would test root's credentials, not the user's.
        mock_preflight.assert_not_called()

    def test_reports_the_agents_configured_for_each_user(
        self, monkeypatch, tmp_path, cli_fs_runner: CliRunner
    ):
        """
        GIVEN alice, whose Claude Code settings cannot be parsed, and bob with Codex
        WHEN setup runs as root
        THEN the registration carries bob's Codex, and nothing for alice: an absent
            user means not inspected
        """
        alice, bob = self._users(tmp_path, "alice", "bob")
        (alice.home / ".claude").mkdir(parents=True)
        (alice.home / ".claude" / "settings.json").write_text("{")
        (bob.home / ".codex").mkdir(parents=True)
        fake_root(monkeypatch, self.SETUP, [alice, bob])
        _live_hook_binary(monkeypatch, tmp_path)

        with patch(f"{self.SETUP}.register_endpoint") as register:
            register.return_value = "registered 2 user(s)"
            result = cli_fs_runner.invoke(cli, self.ARGS)

        assert result.exit_code == 1, result.output
        reports = register.call_args.args[1]
        assert list(reports) == ["bob"]
        assert [(a["name"], a["hooks_installed"]) for a in reports["bob"]] == [
            ("codex", True)
        ]

    def test_current_user_runs_in_process_in_its_own_home(
        self, monkeypatch, tmp_path, cli_fs_runner: CliRunner
    ):
        root = Target(username="root", home=tmp_path / "root", uid=os.getuid())
        (root.home / ".claude").mkdir(parents=True)
        # `sudo` can keep the invoking user's HOME.
        sudo_home = tmp_path / "invoking-user"
        (sudo_home / ".claude").mkdir(parents=True)
        monkeypatch.setenv("GG_USER_HOME_DIR", str(sudo_home))
        monkeypatch.setenv("HOME", str(sudo_home))
        fake_root(monkeypatch, self.SETUP, [root])
        monkeypatch.setattr(
            gg_os.os, "fork", lambda: _raise(AssertionError("forked for root"))
        )

        result = cli_fs_runner.invoke(cli, self.ARGS)

        assert_invoke_ok(result)
        assert "secret scan ai-hook" in _hook_file(
            root.home, ".claude", "settings.json"
        )
        assert not (sudo_home / ".claude" / "settings.json").exists()
        assert os.environ["HOME"] == str(sudo_home)

    def test_one_user_failing_does_not_stop_the_next(
        self, monkeypatch, tmp_path, cli_fs_runner: CliRunner
    ):
        alice, bob = self._users(tmp_path, "alice", "bob")
        (alice.home / ".claude").mkdir(parents=True)
        (alice.home / ".claude" / "settings.json").write_text("{")
        (bob.home / ".claude").mkdir(parents=True)
        fake_root(monkeypatch, self.SETUP, [alice, bob])

        result = cli_fs_runner.invoke(cli, self.ARGS)

        assert result.exit_code == 1, result.output
        assert "could not configure AI hooks for alice" in result.output
        assert "Failed to parse" in result.output
        assert (alice.home / ".claude" / "settings.json").read_text() == "{"
        assert "secret scan ai-hook" in _hook_file(bob.home, ".claude", "settings.json")

    @pytest.mark.parametrize(
        "root_agent_dir, root_configured", [(".claude", True), (".codex", False)]
    )
    def test_agent_flag_forces_users_but_only_detects_for_root(
        self,
        root_agent_dir,
        root_configured,
        monkeypatch,
        tmp_path,
        cli_fs_runner: CliRunner,
    ):
        (alice,) = self._users(tmp_path, "alice")
        alice.home.mkdir()
        root = Target(username="root", home=tmp_path / "root", uid=0)
        (root.home / root_agent_dir).mkdir(parents=True)
        fake_root(monkeypatch, self.SETUP, [alice, root])

        result = cli_fs_runner.invoke(cli, [*self.ARGS, "--agent", "claude-code"])

        assert_invoke_ok(result)
        assert "secret scan ai-hook" in _hook_file(
            alice.home, ".claude", "settings.json"
        )
        root_hook = _hook_file(root.home, ".claude", "settings.json")
        assert ("secret scan ai-hook" in root_hook) is root_configured
        assert not (root.home / ".codex" / "hooks.json").exists()


class TestMachineSetupCodexManagedHook:
    """As root, the Codex hook goes into Codex's requirements.toml, once."""

    SETUP = "ggshield.cmd.machine.setup"
    ARGS = TestMachineSetupAsRoot.ARGS

    @pytest.fixture(autouse=True)
    def _codex_version(self, monkeypatch):
        monkeypatch.setattr(
            "ggshield.verticals.ai.agents.codex.codex_version", lambda: None
        )

    @pytest.mark.skipif(not hasattr(os, "fork"), reason="the root fan-out forks")
    def test_root_writes_requirements_and_drops_user_copies(
        self, monkeypatch, tmp_path, codex_requirements_path, cli_fs_runner: CliRunner
    ):
        """
        GIVEN alice with Codex, and bob with the hooks.json an earlier root setup wrote
        WHEN setup runs as root
        THEN the hook is in requirements.toml with hooks pinned on, in no hooks.json,
            and both users report Codex as configured
        """
        alice, bob = TestMachineSetupAsRoot()._users(tmp_path, "alice", "bob")
        (alice.home / ".codex").mkdir(parents=True)
        (bob.home / ".claude").mkdir(parents=True)
        _live_hook_binary(monkeypatch, tmp_path)
        monkeypatch.setenv("GG_USER_HOME_DIR", str(bob.home))
        install_hooks("codex", mode="global")
        assert "secret scan ai-hook" in _hook_file(bob.home, ".codex", "hooks.json")
        fake_root(monkeypatch, self.SETUP, [alice, bob])

        with patch(f"{self.SETUP}.register_endpoint") as register:
            register.return_value = "registered 2 user(s)"
            result = cli_fs_runner.invoke(cli, self.ARGS)

        assert_invoke_ok(result)
        requirements = codex_requirements_path.read_text()
        assert requirements.count("secret scan ai-hook") == 3
        assert "[features]\nhooks = true" in requirements
        assert not (alice.home / ".codex" / "hooks.json").exists()
        assert "ggshield" not in _hook_file(bob.home, ".codex", "hooks.json")
        assert "secret scan ai-hook" in _hook_file(bob.home, ".claude", "settings.json")
        reports = register.call_args.args[1]
        assert [(a["name"], a["hooks_installed"]) for a in reports["alice"]] == [
            ("codex", True)
        ]
        assert ("codex", True) in [
            (a["name"], a["hooks_installed"]) for a in reports["bob"]
        ]

    @pytest.mark.skipif(not hasattr(os, "fork"), reason="the root fan-out forks")
    def test_root_without_codex_writes_no_requirements(
        self, monkeypatch, tmp_path, codex_requirements_path, cli_fs_runner: CliRunner
    ):
        (alice,) = TestMachineSetupAsRoot()._users(tmp_path, "alice")
        (alice.home / ".codex").mkdir(parents=True)
        fake_root(monkeypatch, self.SETUP, [alice])

        result = cli_fs_runner.invoke(cli, [*self.ARGS, "--exclude-agent", "codex"])

        assert_invoke_ok(result)
        assert not codex_requirements_path.exists()
        assert not (alice.home / ".codex" / "hooks.json").exists()

    def test_non_root_keeps_the_user_hooks_json(
        self, monkeypatch, tmp_path, codex_requirements_path, cli_fs_runner: CliRunner
    ):
        monkeypatch.setenv("GG_USER_HOME_DIR", str(tmp_path))
        (tmp_path / ".codex").mkdir()
        monkeypatch.setattr(f"{self.SETUP}.is_root", lambda: False)
        _live_hook_binary(monkeypatch, tmp_path)

        result = cli_fs_runner.invoke(cli, [*self.ARGS, "--agent", "codex"])

        assert_invoke_ok(result)
        assert "secret scan ai-hook" in _hook_file(tmp_path, ".codex", "hooks.json")
        assert not codex_requirements_path.exists()


class TestMachineSetupOrchestration:
    """`machine setup` runs all four protections by default; flags drop one."""

    AI = "ggshield.cmd.machine.setup._setup_ai_hooks"
    GIT = "ggshield.cmd.machine.setup._setup_git_hooks"
    HT = "ggshield.cmd.machine.setup._setup_honeytokens"
    PLUGINS = "ggshield.cmd.machine.setup._setup_plugins"

    def _run(self, cli_fs_runner, args, ai=True, git=True, ht=True, plugins=True):
        with patch(self.AI, return_value=ai) as m_ai, patch(
            self.GIT, return_value=git
        ) as m_git, patch(self.HT, return_value=ht) as m_ht, patch(
            self.PLUGINS, return_value=plugins
        ) as m_plugins:
            result = cli_fs_runner.invoke(cli, ["machine", "setup", *args])
        return result, m_ai, m_git, m_ht, m_plugins

    def test_runs_all_features_by_default(self, cli_fs_runner: CliRunner):
        result, m_ai, m_git, m_ht, m_plugins = self._run(cli_fs_runner, [])
        assert_invoke_ok(result)
        m_ai.assert_called_once()
        m_git.assert_called_once()
        m_ht.assert_called_once()
        m_plugins.assert_called_once()

    def test_no_ai_hooks_skips_ai(self, cli_fs_runner: CliRunner):
        result, m_ai, m_git, m_ht, _m_plugins = self._run(
            cli_fs_runner, ["--no-ai-hooks"]
        )
        assert_invoke_ok(result)
        m_ai.assert_not_called()
        m_git.assert_called_once()
        m_ht.assert_called_once()

    def test_no_git_hooks_skips_git(self, cli_fs_runner: CliRunner):
        result, _m_ai, m_git, *_ = self._run(cli_fs_runner, ["--no-git-hooks"])
        assert_invoke_ok(result)
        m_git.assert_not_called()

    def test_no_honeytokens_skips_honeytokens(self, cli_fs_runner: CliRunner):
        result, _m_ai, _m_git, m_ht, _m_plugins = self._run(
            cli_fs_runner, ["--no-honeytokens"]
        )
        assert_invoke_ok(result)
        m_ht.assert_not_called()

    def test_no_plugins_skips_plugins(self, cli_fs_runner: CliRunner):
        result, _m_ai, _m_git, m_ht, m_plugins = self._run(
            cli_fs_runner, ["--no-plugins"]
        )
        assert_invoke_ok(result)
        m_plugins.assert_not_called()
        m_ht.assert_called_once()

    def test_failing_feature_returns_nonzero(self, cli_fs_runner: CliRunner):
        result, *_ = self._run(cli_fs_runner, [], git=False)
        assert result.exit_code == 1

    def test_failing_plugin_step_returns_nonzero(self, cli_fs_runner: CliRunner):
        result, *_ = self._run(cli_fs_runner, [], plugins=False)
        assert result.exit_code == 1

    def test_system_flag_forwarded_to_git_hooks(self, cli_fs_runner: CliRunner):
        result, _m_ai, m_git, *_ = self._run(
            cli_fs_runner, ["--system", "--no-ai-hooks", "--no-honeytokens"]
        )
        assert_invoke_ok(result)
        m_git.assert_called_once_with(True)

    def test_system_flag_forwarded_to_plugins(self, cli_fs_runner: CliRunner):
        result, *_rest, m_plugins = self._run(
            cli_fs_runner, ["--system", "--no-ai-hooks", "--no-honeytokens"]
        )
        assert_invoke_ok(result)
        assert m_plugins.call_args.args[1] is True

    def test_git_hooks_default_to_non_system(self, cli_fs_runner: CliRunner):
        result, _m_ai, m_git, *_ = self._run(
            cli_fs_runner, ["--no-ai-hooks", "--no-honeytokens"]
        )
        assert_invoke_ok(result)
        m_git.assert_called_once_with(False)


@patch("ggshield.cmd.machine.setup._setup_endpoint_registration")
@patch("ggshield.cmd.machine.setup.plant_cmd", return_value=0)
def test_setup_plants_every_honeytoken_type(
    m_plant, _m_registration, cli_fs_runner: CliRunner
):
    result = cli_fs_runner.invoke(
        cli, ["machine", "setup", "--no-ai-hooks", "--no-git-hooks", "--no-plugins"]
    )
    assert_invoke_ok(result)
    m_plant.assert_called_once_with(token_type="all")


class TestSetupGitHooks:
    BASE = "ggshield.cmd.machine.setup"

    @pytest.fixture(autouse=True)
    def _no_real_git(self):
        # Nothing in this class may reach the real `git config`: _setup_git_hooks
        # writes core.hooksPath, and an unpinned call would edit the developer's
        # own ~/.gitconfig. Tests that assert on either override them.
        with patch(f"{self.BASE}.get_shadowing_hooks_path", return_value=None), patch(
            f"{self.BASE}.git"
        ) as git_mock:
            self.git_mock = git_mock
            yield

    # ``is_root`` is pinned False so the per-user branch is deterministic even when
    # the test runs as root (e.g. a CI container).
    @patch(f"{BASE}.is_root", return_value=False)
    @patch(f"{BASE}.install_global")
    @patch(f"{BASE}.get_global_hook_dir_path", return_value=None)
    @patch(f"{BASE}.get_default_global_hook_dir_path")
    def test_installs_absent_hooks(
        self, mock_dir, _mock_cfg, mock_install, _mock_root, tmp_path
    ):
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path  # empty dir -> both hooks absent
        assert _setup_git_hooks(system=False) is True
        assert mock_install.call_count == 2  # pre-commit + pre-push

    @patch(f"{BASE}.install_global")
    def test_skips_git_hooks_without_git(self, mock_install, no_git, capsys):
        """
        GIVEN git cannot be found
        WHEN the git hooks step runs
        THEN it warns, installs nothing, and does not fail the setup
        """
        from ggshield.cmd.machine.setup import _setup_git_hooks

        assert _setup_git_hooks(system=False) is True
        mock_install.assert_not_called()
        self.git_mock.assert_not_called()
        captured = capsys.readouterr()
        assert "git hooks skipped: no git" in captured.out + captured.err

    @patch(f"{BASE}.is_root", return_value=False)
    @patch(f"{BASE}.install_global")
    @patch(f"{BASE}.get_global_hook_dir_path", return_value=None)
    @patch(f"{BASE}.get_default_global_hook_dir_path")
    def test_skips_existing_ggshield_hooks(
        self, mock_dir, _mock_cfg, mock_install, _mock_root, tmp_path
    ):
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path
        for hook_type in ("pre-commit", "pre-push"):
            (tmp_path / hook_type).write_text(_current_hook(hook_type))
        assert _setup_git_hooks(system=False) is True
        mock_install.assert_not_called()

    @patch(f"{BASE}.is_root", return_value=False)
    @patch(f"{BASE}.install_global")
    @patch(f"{BASE}.get_global_hook_dir_path", return_value=None)
    @patch(f"{BASE}.get_default_global_hook_dir_path")
    def test_leaves_foreign_hooks_untouched(
        self, mock_dir, _mock_cfg, mock_install, _mock_root, tmp_path
    ):
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path
        (tmp_path / "pre-commit").write_text("#!/bin/sh\nother-tool\n")
        (tmp_path / "pre-push").write_text(_current_hook("pre-push"))
        # A foreign hook means the machine has no ggshield pre-commit at all, so
        # setup must not report success.
        assert _setup_git_hooks(system=False) is False
        mock_install.assert_not_called()
        assert (tmp_path / "pre-commit").read_text() == "#!/bin/sh\nother-tool\n"

    @patch(f"{BASE}.is_root", return_value=False)
    @patch(f"{BASE}.install_global")
    @patch(f"{BASE}.get_global_hook_dir_path", return_value=None)
    @patch(f"{BASE}.get_default_global_hook_dir_path")
    def test_repairs_stale_hooks_in_place(
        self, mock_dir, _mock_cfg, mock_install, _mock_root, tmp_path
    ):
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path
        for hook_type in ("pre-commit", "pre-push"):
            (tmp_path / hook_type).write_text(_legacy_hook(hook_type))
        assert _setup_git_hooks(system=False) is True
        mock_install.assert_not_called()
        for hook_type in ("pre-commit", "pre-push"):
            assert hook_is_outdated(tmp_path / hook_type) is False

    @patch(f"{BASE}.is_root", return_value=False)
    @patch(f"{BASE}.install_global")
    @patch(f"{BASE}.get_global_hook_dir_path", return_value=None)
    @patch(f"{BASE}.get_default_global_hook_dir_path")
    def test_hand_edited_stale_hook_fails_without_being_touched(
        self, mock_dir, _mock_cfg, _mock_install, _mock_root, tmp_path
    ):
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path
        content = "#!/bin/sh\nggshield secret scan pre-commit --exit-zero\n"
        (tmp_path / "pre-commit").write_text(content)
        (tmp_path / "pre-push").write_text(_current_hook("pre-push"))
        assert _setup_git_hooks(system=False) is False
        assert (tmp_path / "pre-commit").read_text() == content

    @patch(f"{BASE}.is_root", return_value=False)
    @patch(f"{BASE}.install_global")
    @patch(f"{BASE}.get_global_hook_dir_path", return_value=None)
    @patch(f"{BASE}.get_default_global_hook_dir_path")
    def test_points_git_at_a_dir_holding_leftover_hooks(
        self, mock_dir, _mock_cfg, mock_install, _mock_root, tmp_path
    ):
        """A leftover hook made setup skip the installer, and the installer is what
        sets core.hooksPath -- so setup reported success on a machine where git still
        ran no hook at all."""
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path
        for hook_type in ("pre-commit", "pre-push"):
            (tmp_path / hook_type).write_text(_current_hook(hook_type))

        assert _setup_git_hooks(system=False) is True

        mock_install.assert_not_called()
        self.git_mock.assert_called_once_with(
            ["config", "--global", "core.hooksPath", str(tmp_path)],
            ignore_git_config=False,
        )

    @patch(f"{BASE}.is_root", return_value=False)
    @patch(f"{BASE}.install_global")
    @patch(f"{BASE}.get_default_global_hook_dir_path")
    def test_does_not_touch_an_already_configured_hooks_path(
        self, mock_dir, mock_install, _mock_root, tmp_path
    ):
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path
        for hook_type in ("pre-commit", "pre-push"):
            (tmp_path / hook_type).write_text(_current_hook(hook_type))
        with patch(f"{self.BASE}.get_global_hook_dir_path", return_value=tmp_path):
            assert _setup_git_hooks(system=False) is True
        self.git_mock.assert_not_called()

    @patch(f"{BASE}.is_root", return_value=False)
    @patch(f"{BASE}.install_system")
    @patch(f"{BASE}.get_system_hook_dir_path", return_value=None)
    @patch(f"{BASE}.get_default_system_hook_dir_path")
    def test_system_scope_via_flag(
        self, mock_dir, _mock_cfg, mock_install, _mock_root, tmp_path
    ):
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path
        assert _setup_git_hooks(system=True) is True
        assert mock_install.call_count == 2  # install_system, not install_global

    @patch(f"{BASE}.is_root", return_value=True)
    @patch(f"{BASE}.install_system")
    @patch(f"{BASE}.get_system_hook_dir_path", return_value=None)
    @patch(f"{BASE}.get_default_system_hook_dir_path")
    def test_system_scope_when_root(
        self, mock_dir, _mock_cfg, mock_install, _mock_root, tmp_path
    ):
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path
        assert _setup_git_hooks(system=False) is True  # root implies system scope
        assert mock_install.call_count == 2

    @patch(f"{BASE}.is_root", return_value=False)
    @patch(f"{BASE}.install_global")
    @patch(f"{BASE}.get_global_hook_dir_path", return_value=None)
    @patch(f"{BASE}.get_default_global_hook_dir_path")
    def test_warns_when_a_core_hookspath_override_shadows(
        self, mock_dir, _mock_cfg, _mock_install, _mock_root, tmp_path, capsys
    ):
        from ggshield.cmd.machine.setup import _setup_git_hooks

        mock_dir.return_value = tmp_path
        with patch(
            f"{self.BASE}.get_shadowing_hooks_path",
            return_value=Path("/repo/.husky/_"),
        ):
            _setup_git_hooks(system=False)
        captured = capsys.readouterr()
        assert "core.hooksPath override" in captured.out + captured.err


class TestHoneytokenPlant:
    @patch("ggshield.cmd.honeytoken.plant.resolve_targets", return_value=[])
    def test_plant_is_not_deprecated(self, _targets, cli_fs_runner: CliRunner):
        """`honeytoken plant` stays a first-class command (not deprecated)."""
        result = cli_fs_runner.invoke(cli, ["honeytoken", "plant"])
        assert "deprecated" not in result.output.lower()


class TestSetupPlugins:
    """The plugin step installs what the account is entitled to, and only that.

    Entitlement comes from the catalog (`available` / `reason`), so these tests
    drive the catalog rather than any notion of a plan.
    """

    BASE = "ggshield.cmd.machine.setup"

    def _plugin(
        self,
        name="machine_scan",
        available=True,
        latest="1.2.0",
        reason=None,
        has_artifact=True,
    ):
        return PluginInfo(
            name=name,
            display_name=name.replace("_", " ").title(),
            description="",
            available=available,
            latest_version=latest,
            reason=reason,
            has_artifact_for_platform=has_artifact,
        )

    @contextmanager
    def _catalog(
        self,
        plugins=None,
        error=None,
        installed=None,
        enabled=None,
        root=False,
        plugins_dir="/plugins",
    ):
        """Pin the catalog call, the on-disk lookup and the enabled plugins.

        ``installed`` maps a catalog reference to the version on disk, under
        ``/plugins``; ``enabled`` lists the ones the loader sees enabled
        (default: all installed ones). ``plugins_dir`` is the machine-wide
        plugin dir.
        """
        installed = installed or {}
        enabled = set(installed) if enabled is None else set(enabled)
        api_client = Mock()
        if error is not None:
            api_client.get_available_plugins.side_effect = error
        else:
            api_client.get_available_plugins.return_value = PluginCatalog(
                plugins=plugins or []
            )

        def wheel(name):
            return Path(f"/plugins/{name}/{name}-{installed[name]}.whl")

        downloader = Mock()
        downloader.plugins_dir = Path(plugins_dir)
        downloader.get_installed_version.side_effect = lambda name, **_: (
            installed.get(name)
        )
        downloader.get_wheel_path.side_effect = lambda name, **_: (
            wheel(name) if name in installed else None
        )
        with patch(f"{self.BASE}.create_client_from_config"), patch(
            f"{self.BASE}.PluginAPIClient", return_value=api_client
        ), patch(f"{self.BASE}.PluginDownloader", return_value=downloader), patch(
            f"{self.BASE}.EnterpriseConfig"
        ), patch(
            f"{self.BASE}._enabled_wheel_paths",
            return_value={wheel(name).resolve() for name in enabled},
        ), patch(
            f"{self.BASE}.is_root", return_value=root
        ), patch(
            f"{self.BASE}.get_system_plugins_dir", return_value=Path(plugins_dir)
        ), patch(
            f"{self.BASE}.enable_installed_plugin",
            side_effect=lambda _config, name, *_args: name,
        ) as m_enable, patch(
            f"{self.BASE}.install_plugin_from_platform"
        ) as m_install:
            m_install.enable = m_enable
            yield m_install

    def _run(self, cli_fs_runner, *extra_args):
        return cli_fs_runner.invoke(
            cli,
            [
                "machine",
                "setup",
                *extra_args,
                "--no-ai-hooks",
                "--no-git-hooks",
                "--no-honeytokens",
            ],
        )

    def test_installs_every_available_plugin(self, cli_fs_runner: CliRunner):
        plugins = [self._plugin("machine_scan"), self._plugin("tokenscanner")]
        with self._catalog(plugins) as m_install:
            m_install.side_effect = lambda _client, name, **kwargs: InstalledPlugin(
                name=name, version="1.2.0"
            )
            result = self._run(cli_fs_runner)
        assert_invoke_ok(result)
        assert [call.args[1] for call in m_install.call_args_list] == [
            "machine_scan",
            "tokenscanner",
        ]
        assert "installed machine_scan v1.2.0" in result.output

    def test_skips_plugin_the_account_cannot_install(self, cli_fs_runner: CliRunner):
        plugins = [
            self._plugin(
                "machine_scan",
                available=False,
                latest=None,
                reason="Business or Enterprise plans only",
            )
        ]
        with self._catalog(plugins) as m_install:
            result = self._run(cli_fs_runner)
        # Not entitled is a normal outcome, not a setup failure.
        assert_invoke_ok(result)
        m_install.assert_not_called()
        assert "no plugins available for this account" in result.output
        assert "Business or Enterprise plans only" in result.output

    def test_skips_plugin_with_no_build_for_this_platform(
        self, cli_fs_runner: CliRunner
    ):
        """Entitlement comes from the account only: a plugin with no artifact for
        this machine is skipped, not downloaded into a 404 that fails setup."""
        plugins = [
            self._plugin("machine_scan", has_artifact=False),
            self._plugin("tokenscanner"),
        ]
        with self._catalog(plugins) as m_install:
            m_install.return_value = InstalledPlugin(
                name="tokenscanner", version="1.2.0"
            )
            result = self._run(cli_fs_runner)
        assert_invoke_ok(result)
        assert [call.args[1] for call in m_install.call_args_list] == ["tokenscanner"]
        assert "machine_scan: not available for this platform; skipped" in (
            result.output
        )

    def test_plugin_system_disabled_is_not_a_failure(self, cli_fs_runner: CliRunner):
        with self._catalog(error=PluginsNotEnabledError()) as m_install:
            result = self._run(cli_fs_runner)
        assert_invoke_ok(result)
        m_install.assert_not_called()
        assert "not enabled on this workspace" in result.output

    def test_unreachable_catalog_is_not_a_failure(self, cli_fs_runner: CliRunner):
        with self._catalog(error=PluginAPIError("boom")) as m_install:
            result = self._run(cli_fs_runner)
        assert_invoke_ok(result)
        m_install.assert_not_called()
        assert "could not fetch the plugin catalog" in result.output

    def test_already_installed_plugin_is_left_alone(self, cli_fs_runner: CliRunner):
        with self._catalog(
            [self._plugin("machine_scan", latest="1.2.0")],
            installed={"machine_scan": "1.2.0"},
        ) as m_install:
            result = self._run(cli_fs_runner)
        assert_invoke_ok(result)
        m_install.assert_not_called()
        assert "machine_scan already installed v1.2.0" in result.output

    def test_outdated_plugin_points_at_plugin_update(self, cli_fs_runner: CliRunner):
        # `setup` adds what is missing; upgrading stays an explicit `plugin update`.
        with self._catalog(
            [self._plugin("machine_scan", latest="1.3.0")],
            installed={"machine_scan": "1.2.0"},
        ) as m_install:
            result = self._run(cli_fs_runner)
        assert_invoke_ok(result)
        m_install.assert_not_called()
        assert "v1.3.0 available" in result.output
        assert "ggshield plugin update --all" in result.output

    def test_failed_install_of_entitled_plugin_fails_setup(
        self, cli_fs_runner: CliRunner
    ):
        with self._catalog([self._plugin("machine_scan")]) as m_install:
            m_install.side_effect = PluginAPIError("download failed")
            result = self._run(cli_fs_runner)
        assert result.exit_code == 1
        assert "could not install machine_scan" in result.output

    def test_one_failing_plugin_does_not_stop_the_others(
        self, cli_fs_runner: CliRunner
    ):
        plugins = [self._plugin("machine_scan"), self._plugin("tokenscanner")]
        with self._catalog(plugins) as m_install:
            m_install.side_effect = [
                PluginAPIError("download failed"),
                InstalledPlugin(name="tokenscanner", version="1.2.0"),
            ]
            result = self._run(cli_fs_runner)
        assert result.exit_code == 1
        assert "could not install machine_scan" in result.output
        assert "installed tokenscanner v1.2.0" in result.output

    def test_installed_but_disabled_plugin_is_enabled(self, cli_fs_runner: CliRunner):
        """A wheel on disk with its config row disabled or missing is not set up:
        setup enables it rather than reporting it as already installed."""
        with self._catalog(
            [self._plugin("machine_scan", latest="1.2.0")],
            installed={"machine_scan": "1.2.0"},
            enabled=[],
        ) as m_install:
            result = self._run(cli_fs_runner)
        assert_invoke_ok(result)
        m_install.assert_not_called()
        m_install.enable.assert_called_once()
        assert m_install.enable.call_args.args[1:] == (
            "machine_scan",
            "1.2.0",
            Path("/plugins/machine_scan/machine_scan-1.2.0.whl"),
        )
        assert "enabled machine_scan v1.2.0" in result.output
        assert "already installed" not in result.output

    def test_newer_version_is_compared_as_a_version(self, cli_fs_runner: CliRunner):
        # As strings "1.10.0" < "1.9.0": the hint must not claim a downgrade.
        with self._catalog(
            [self._plugin("machine_scan", latest="1.9.0")],
            installed={"machine_scan": "1.10.0"},
        ):
            result = self._run(cli_fs_runner)
        assert_invoke_ok(result)
        assert "machine_scan already installed v1.10.0" in result.output
        assert "available" not in result.output

    def test_auth_failure_is_not_reported_as_unreachable_catalog(
        self, cli_fs_runner: CliRunner
    ):
        with self._catalog(
            error=APIKeyCheckError("https://api.gitguardian.com", "Invalid API key.")
        ) as m_install:
            result = self._run(cli_fs_runner)
        assert result.exit_code == 1
        m_install.assert_not_called()
        assert "could not authenticate to GitGuardian: Invalid API key." in (
            result.output
        )
        assert "could not fetch the plugin catalog" not in result.output

    def test_rejected_api_key_is_an_auth_failure(self, cli_fs_runner: CliRunner):
        response = requests.Response()
        response.status_code = 401
        error = PluginAPIError("Failed to fetch plugins: 401 Unauthorized")
        error.__cause__ = requests.HTTPError(response=response)
        with self._catalog(error=error) as m_install:
            result = self._run(cli_fs_runner)
        assert result.exit_code == 1
        m_install.assert_not_called()
        assert "GitGuardian rejected the API key" in result.output
        assert "ggshield auth login" in result.output

    def test_system_without_root_does_not_install_per_user(
        self, cli_fs_runner: CliRunner
    ):
        with self._catalog([self._plugin("machine_scan")], root=False) as m_install:
            result = cli_fs_runner.invoke(
                cli,
                [
                    "machine",
                    "setup",
                    "--system",
                    "--no-ai-hooks",
                    "--no-git-hooks",
                    "--no-honeytokens",
                ],
            )
        assert result.exit_code == 1
        m_install.assert_not_called()
        assert "needs root" in result.output

    def test_system_without_root_passes_when_set_up_machine_wide(
        self, cli_fs_runner: CliRunner
    ):
        """After `sudo ggshield machine setup`, a user's `--system` run finds the
        plugin installed and enabled machine-wide: nothing needs root."""
        with self._catalog(
            [self._plugin("machine_scan")],
            installed={"machine_scan": "1.2.0"},
            root=False,
        ) as m_install:
            result = self._run(cli_fs_runner, "--system")
        assert_invoke_ok(result)
        m_install.assert_not_called()
        m_install.enable.assert_not_called()
        assert "machine_scan already installed v1.2.0" in result.output
        assert "needs root" not in result.output

    def test_system_without_root_ignores_a_per_user_install(
        self, cli_fs_runner: CliRunner
    ):
        """A copy in the user's own plugin dir does not set the machine up."""
        with self._catalog(
            [self._plugin("machine_scan")],
            installed={"machine_scan": "1.2.0"},
            root=False,
            plugins_dir="/system/plugins",
        ) as m_install:
            result = self._run(cli_fs_runner, "--system")
        assert result.exit_code == 1
        m_install.assert_not_called()
        assert "installing machine_scan machine-wide needs root" in result.output
        assert "already installed" not in result.output

    def test_system_without_root_does_not_enable_per_user(
        self, cli_fs_runner: CliRunner
    ):
        with self._catalog(
            [self._plugin("machine_scan")],
            installed={"machine_scan": "1.2.0"},
            enabled=[],
            root=False,
        ) as m_install:
            result = self._run(cli_fs_runner, "--system")
        assert result.exit_code == 1
        m_install.enable.assert_not_called()
        assert "enabling machine_scan machine-wide needs root" in result.output

    def test_system_as_root_installs(self, cli_fs_runner: CliRunner):
        with self._catalog([self._plugin("machine_scan")], root=True) as m_install:
            m_install.return_value = InstalledPlugin(
                name="machine_scan", version="1.2.0"
            )
            result = cli_fs_runner.invoke(
                cli,
                [
                    "machine",
                    "setup",
                    "--system",
                    "--no-ai-hooks",
                    "--no-git-hooks",
                    "--no-honeytokens",
                ],
            )
        assert_invoke_ok(result)
        m_install.assert_called_once()

    def test_root_reinstalls_a_plugin_only_in_its_own_dir(
        self, cli_fs_runner: CliRunner
    ):
        """A root run provisions every user: a copy in root's per-user plugin
        dir (outside the machine-wide one) does not count as installed."""
        with self._catalog(
            [self._plugin("machine_scan")],
            installed={"machine_scan": "1.2.0"},
            root=True,
            plugins_dir="/system/plugins",
        ) as m_install:
            m_install.return_value = InstalledPlugin(
                name="machine_scan", version="1.2.0"
            )
            result = self._run(cli_fs_runner)
        assert_invoke_ok(result)
        m_install.assert_called_once()
        assert "installed machine_scan v1.2.0" in result.output

    @pytest.mark.parametrize("root", [True, False])
    def test_enabled_check_reads_the_config_layer_setup_targets(self, root):
        """Root checks the machine-wide config only (what every user gets); a
        user checks the effective one, so an admin's machine-wide enable counts."""
        from ggshield.cmd.machine.setup import _enabled_wheel_paths

        enabled = Mock(is_enabled=True, wheel_path=Path("/plugins/a/a.whl"))
        disabled = Mock(is_enabled=False, wheel_path=Path("/plugins/b/b.whl"))
        with patch(f"{self.BASE}.is_root", return_value=root), patch(
            f"{self.BASE}.EnterpriseConfig"
        ) as m_config, patch(f"{self.BASE}.PluginLoader") as m_loader:
            m_loader.return_value.discover_plugins.return_value = [enabled, disabled]
            assert _enabled_wheel_paths() == {Path("/plugins/a/a.whl").resolve()}
        if root:
            m_loader.assert_called_once_with(m_config.load.return_value)
        else:
            m_loader.assert_called_once_with(m_config.load_effective.return_value)
