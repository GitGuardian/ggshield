import json
import os
import sys
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner
from pygitguardian.models import APITokensResponse, HealthCheckResponse

from ggshield.__main__ import cli
from ggshield.cmd.machine.doctor import (
    Check,
    _check_ai_hook_activity,
    _check_ai_hooks,
    _check_auth_and_scopes,
    _check_git_hooks,
    _check_git_hooks_precedence,
    _check_plugin_native,
    _check_scopes,
    _is_plugin_installed,
)
from ggshield.core.errors import GIT_INSTALL_HINT
from ggshield.verticals.ai.agents import AGENTS
from ggshield.verticals.ai.installation import AgentHookStatus, install_hooks
from ggshield.verticals.ai.status import describe, read_status, record_run
from ggshield.verticals.honeytoken.targets import Target
from tests.unit.cmd.machine.test_setup import _current_hook, _legacy_hook, fake_root
from tests.unit.conftest import assert_invoke_ok


BASE = "ggshield.cmd.machine.doctor"


class TestDoctorCommand:
    def test_doctor_appears_in_machine_help(self, cli_fs_runner: CliRunner):
        result = cli_fs_runner.invoke(cli, ["machine", "--help"])
        assert_invoke_ok(result)
        assert "doctor" in result.output

    def _run(self, cli_fs_runner, *, auth_ok, ai_ok, git_ok, plugin_installed):
        auth = Check("Authentication", auth_ok)
        with patch(
            f"{BASE}._check_auth_and_scopes", return_value=(["scan"], auth)
        ), patch(f"{BASE}._is_plugin_installed", return_value=plugin_installed), patch(
            f"{BASE}._check_ai_hooks", return_value=Check("AI hooks", ai_ok)
        ), patch(
            f"{BASE}._check_ai_hook_activity",
            return_value=Check("AI hook activity", True),
        ), patch(
            f"{BASE}._check_git_hooks", return_value=Check("Git hooks", git_ok)
        ), patch(
            f"{BASE}._check_git_hooks_precedence",
            return_value=Check("Git hook precedence", True),
        ), patch(
            f"{BASE}._check_scopes", return_value=[Check("Scope", True)]
        ), patch(
            f"{BASE}._check_plugin_native", return_value=Check("Plugin", True)
        ) as m_plugin:
            result = cli_fs_runner.invoke(cli, ["machine", "doctor"])
        return result, m_plugin

    @patch(f"{BASE}.get_global_hook_dir_path")
    @patch(f"{BASE}.get_shadowing_hooks_path")
    def test_git_hooks_skipped_without_git(
        self, m_shadow, m_hook_dir, no_git, cli_fs_runner: CliRunner
    ):
        """
        GIVEN git cannot be found and every other check passes
        WHEN machine doctor runs
        THEN neither git hook check calls git, both are listed as skipped with the
        install hint, and the exit code is 0
        """
        auth = Check("Authentication", True)
        with patch(
            f"{BASE}._check_auth_and_scopes", return_value=(["scan"], auth)
        ), patch(f"{BASE}._is_plugin_installed", return_value=False), patch(
            f"{BASE}._check_ai_hooks", return_value=Check("AI hooks", True)
        ), patch(
            f"{BASE}._check_ai_hook_activity",
            return_value=Check("AI hook activity", True),
        ), patch(
            f"{BASE}._check_scopes", return_value=[Check("Scope", True)]
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "doctor"])
        assert_invoke_ok(result)
        m_hook_dir.assert_not_called()
        m_shadow.assert_not_called()
        assert "- Git hooks — skipped: no git\n" in result.output
        assert "- Git hook precedence — skipped: no git\n" in result.output
        assert "✓ Git hook" not in result.output
        assert result.output.count(f"↳ fix: {GIT_INSTALL_HINT}") == 2
        assert (
            "correctly set up, except for the skipped checks: "
            "Git hooks, Git hook precedence." in result.output
        )

    def test_skipped_check_is_not_a_failure(self):
        """
        GIVEN a skipped check
        WHEN it is inspected
        THEN it is neither passing nor failing
        """
        check = Check.skip("Git hooks", "no git", "install git")
        assert check.skipped is True
        assert check.failed is False
        assert check.detail == "skipped: no git"
        assert check.fix == "install git"

    def test_exit_zero_when_all_pass(self, cli_fs_runner: CliRunner):
        result, _ = self._run(
            cli_fs_runner, auth_ok=True, ai_ok=True, git_ok=True, plugin_installed=False
        )
        assert result.exit_code == 0
        assert "correctly set up" in result.output

    def test_exit_nonzero_when_a_check_fails(self, cli_fs_runner: CliRunner):
        result, _ = self._run(
            cli_fs_runner,
            auth_ok=True,
            ai_ok=False,
            git_ok=True,
            plugin_installed=False,
        )
        assert result.exit_code == 1
        assert "failed" in result.output

    def test_plugin_check_skipped_without_plugin(self, cli_fs_runner: CliRunner):
        _result, m_plugin = self._run(
            cli_fs_runner, auth_ok=True, ai_ok=True, git_ok=True, plugin_installed=False
        )
        m_plugin.assert_not_called()

    def test_plugin_check_runs_with_plugin(self, cli_fs_runner: CliRunner):
        _result, m_plugin = self._run(
            cli_fs_runner, auth_ok=True, ai_ok=True, git_ok=True, plugin_installed=True
        )
        m_plugin.assert_called_once()


class TestCheckAuthAndScopes:
    def _health(self, status_code, detail="ok"):
        return MagicMock(
            spec=HealthCheckResponse, status_code=status_code, detail=detail
        )

    def test_healthy_returns_scopes(self):
        client = MagicMock()
        client.health_check.return_value = self._health(200)
        token = MagicMock(spec=APITokensResponse, scopes=["scan", "honeytokens:write"])
        with patch(f"{BASE}.create_client_from_config", return_value=client), patch(
            f"{BASE}.safe_api_tokens", return_value=token
        ):
            scopes, check = _check_auth_and_scopes(MagicMock())
        assert check.ok is True
        assert scopes == ["scan", "honeytokens:write"]

    def test_unhealthy_fails_and_no_scopes(self):
        client = MagicMock()
        client.health_check.return_value = self._health(401, detail="bad token")
        with patch(f"{BASE}.create_client_from_config", return_value=client):
            scopes, check = _check_auth_and_scopes(MagicMock())
        assert check.ok is False
        assert "bad token" in check.detail
        assert scopes is None

    def test_client_error_fails_gracefully(self):
        with patch(
            f"{BASE}.create_client_from_config", side_effect=RuntimeError("no key")
        ):
            scopes, check = _check_auth_and_scopes(MagicMock())
        assert check.ok is False
        assert "no key" in check.detail
        assert scopes is None


class TestCheckAiHooks:
    def test_all_installed(self):
        with patch(
            f"{BASE}.ai_hook_posture",
            return_value=[AgentHookStatus("Claude Code", True)],
        ):
            assert _check_ai_hooks().ok is True

    def test_some_missing(self):
        with patch(
            f"{BASE}.ai_hook_posture",
            return_value=[
                AgentHookStatus("Claude Code", True),
                AgentHookStatus("Cursor", False),
            ],
        ):
            check = _check_ai_hooks()
        assert check.ok is False
        assert "Cursor" in check.detail

    def test_none_detected_is_ok(self):
        with patch(f"{BASE}.ai_hook_posture", return_value=[]):
            assert _check_ai_hooks().ok is True


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the root fan-out forks")
class TestCheckAiHooksAsRoot:
    """As root, doctor reports the AI hook of every user, read as that user."""

    def _user(self, tmp_path, monkeypatch, name, uid, agent_dir, installed):
        home = tmp_path / name
        (home / agent_dir).mkdir(parents=True)
        if installed:
            monkeypatch.setenv("GG_USER_HOME_DIR", str(home))
            install_hooks("claude-code", mode="global")
        return Target(username=name, home=home, uid=uid)

    def test_reports_each_user(self, tmp_path, monkeypatch):
        me = os.getuid()
        alice = self._user(tmp_path, monkeypatch, "alice", me + 1, ".claude", True)
        bob = self._user(tmp_path, monkeypatch, "bob", me + 2, ".codex", False)
        fake_root(monkeypatch, BASE, [alice, bob])

        check = _check_ai_hooks()

        assert check.ok is False
        assert check.detail == (
            "installed for: alice (Claude Code). not installed for: bob (Codex)"
        )
        assert "as root" in check.fix

    def test_ok_when_every_user_is_covered(self, tmp_path, monkeypatch):
        alice = self._user(
            tmp_path, monkeypatch, "alice", os.getuid() + 1, ".claude", True
        )
        fake_root(monkeypatch, BASE, [alice])

        check = _check_ai_hooks()

        assert check.ok is True
        assert check.detail == "installed for: alice (Claude Code)"

    def test_a_user_that_cannot_be_read_fails_the_check(self, tmp_path, monkeypatch):
        me = os.getuid()
        alice = self._user(tmp_path, monkeypatch, "alice", me + 1, ".claude", True)
        carol = Target(username="carol", home=tmp_path / "carol", uid=me + 3)
        credentials = fake_root(monkeypatch, BASE, [alice, carol])
        credentials.side_effect = lambda uid: (
            _raise(KeyError("no such uid")) if uid == carol.uid else ("x", 0, [])
        )

        check = _check_ai_hooks()

        assert check.ok is False
        assert check.detail.startswith("installed for: alice (Claude Code). ")
        assert "could not check: carol (" in check.detail


def _raise(error: Exception):
    raise error


CLAUDE_EVENT = json.dumps(
    {
        "session_id": "s",
        "transcript_path": "/home/u/.claude/projects/p/x.jsonl",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
    }
)


class TestCheckAiHookActivity:
    """What each agent's hook last did, from the status it keeps on this machine."""

    NOW = 1_800_000_000

    @pytest.mark.parametrize(
        ("status", "expected"),
        [
            (None, (True, "no data")),
            ({"version": 1, "configured_at": 1}, (True, "configured, never ran")),
            (
                {"version": 1, "last_run": NOW - 60, "last_outcome": "skipped"},
                (True, "ran 1m ago, nothing to scan yet"),
            ),
            (
                {"version": 1, "last_run": NOW, "last_scan": NOW - 2 * 3600},
                (True, "last scan 2h ago"),
            ),
            (
                {
                    "version": 1,
                    "last_run": NOW,
                    "last_outcome": "failed",
                    "last_error": "token unreadable",
                },
                (False, "runs but never scanned: token unreadable"),
            ),
        ],
        ids=["no_file", "configured", "skipped", "scanned", "failed_never_scanned"],
    )
    def test_each_state_reads_as_one_phrase(self, status, expected):
        assert describe(status, self.NOW) == expected

    def test_a_hook_that_stopped_scanning_says_since_when(self):
        last_scan = self.NOW - 3 * 86400
        status = {
            "version": 1,
            "last_run": self.NOW,
            "last_scan": last_scan,
            "last_outcome": "failed",
            "last_error": "token unreadable",
        }
        since = datetime.fromtimestamp(last_scan).strftime("%a %d %b %H:%M")
        assert describe(status, self.NOW) == (
            False,
            f"runs but not scanning since {since}: token unreadable",
        )

    def test_a_timestamp_out_of_range_does_not_crash(self):
        status = {
            "version": 1,
            "last_run": 1,
            "last_scan": 10**20,
            "last_outcome": "failed",
            "last_error": "boom",
        }
        assert describe(status, self.NOW) == (
            False,
            f"runs but not scanning since {10**20}: boom",
        )

    def test_a_torn_write_keeps_the_previous_status(self, monkeypatch):
        """
        GIVEN a status on disk, and a write that fails half way
        WHEN a run is recorded
        THEN the previous status stays in place
        """
        record_run(CLAUDE_EVENT, "scanned")
        before = read_status("claude-code")
        monkeypatch.setattr(
            "ggshield.verticals.ai.status.write_private_json",
            lambda path, data: path.write_text('{"version": 1, "last'),
        )
        record_run(CLAUDE_EVENT, "failed", "boom")
        assert read_status("claude-code") == before

    @pytest.fixture
    def present(self, monkeypatch):
        """Claude Code and Cursor are on this machine, nothing else."""
        agents = {name: AGENTS[name] for name in ("claude-code", "cursor")}
        monkeypatch.setattr(f"{BASE}.AGENTS", agents)
        for agent in agents.values():
            monkeypatch.setattr(agent, "is_present", lambda: True)

    def test_setup_then_a_failed_run(self, present, monkeypatch):
        """
        GIVEN `machine setup` configured Claude Code, and Cursor has no status file
        WHEN doctor runs, then again once a Claude Code run could not scan
        THEN Claude Code reads "configured, never ran" then fails the check with
             the error, and Cursor reads "no data", never "never ran"
        """
        monkeypatch.setattr(f"{BASE}.is_root", lambda: False)
        install_hooks("claude-code", mode="global")

        check = _check_ai_hook_activity()
        assert check.ok is True
        assert check.lines == [
            "Claude Code: configured, never ran",
            "Cursor: no data",
        ]

        record_run(CLAUDE_EVENT, "failed", "token unreadable")
        check = _check_ai_hook_activity()
        assert check.ok is False
        assert check.lines[0] == "Claude Code: runs but never scanned: token unreadable"
        assert "--probe" in check.fix

    @pytest.mark.skipif(not hasattr(os, "fork"), reason="the root fan-out forks")
    def test_as_root_each_user_is_reported(self, present, tmp_path, monkeypatch):
        me = os.getuid()
        alice = Target(username="alice", home=tmp_path / "alice", uid=me + 1)
        bob = Target(username="bob", home=tmp_path / "bob", uid=me + 2)
        fake_root(monkeypatch, BASE, [alice, bob])
        record_run(CLAUDE_EVENT, "scanned")

        check = _check_ai_hook_activity()

        assert check.ok is True
        assert check.lines == [
            "alice: Claude Code: last scan just now",
            "alice: Cursor: no data",
            "bob: Claude Code: last scan just now",
            "bob: Cursor: no data",
        ]


class TestCheckGitHooks:
    """Only a configured ``core.hooksPath`` counts. Git runs exactly one hooks
    directory, so the scope that is not configured -- and the directory ggshield
    *would* install into when nothing points git at it -- must not sway the verdict.
    """

    def _patch_dirs(self, global_dir, system_dir):
        """None means that scope has no core.hooksPath configured."""
        return patch.multiple(
            BASE,
            get_global_hook_dir_path=MagicMock(return_value=global_dir),
            get_system_hook_dir_path=MagicMock(return_value=system_dir),
        )

    def test_ok_when_present_in_global(self, tmp_path):
        (global_dir := tmp_path / "g").mkdir()
        for hook in ("pre-commit", "pre-push"):
            (global_dir / hook).write_text(_current_hook(hook))
        with self._patch_dirs(global_dir, None):
            assert _check_git_hooks().ok is True

    def test_fail_when_no_hooks_path_is_configured(self, tmp_path):
        """Without core.hooksPath git runs each repo's own hooks, whatever files
        happen to sit in the directory ggshield would install into."""
        with self._patch_dirs(None, None):
            check = _check_git_hooks()
        assert check.ok is False
        assert "core.hooksPath" in check.detail

    def test_fail_when_split_across_global_and_system(self, tmp_path):
        """Git reads one directory, so a hook in the out-ranked scope never runs."""
        (global_dir := tmp_path / "g").mkdir()
        (system_dir := tmp_path / "s").mkdir()
        (global_dir / "pre-commit").write_text(_current_hook("pre-commit"))
        (system_dir / "pre-push").write_text(_current_hook("pre-push"))
        with self._patch_dirs(global_dir, system_dir):
            check = _check_git_hooks()
        assert check.ok is False
        assert "pre-push" in check.detail and "pre-commit" not in check.detail

    def test_fail_when_missing(self, tmp_path):
        (global_dir := tmp_path / "g").mkdir()
        with self._patch_dirs(global_dir, None):
            check = _check_git_hooks()
        assert check.ok is False
        assert "pre-commit" in check.detail and "pre-push" in check.detail

    def test_fail_on_foreign_hook(self, tmp_path):
        (global_dir := tmp_path / "g").mkdir()
        for hook in ("pre-commit", "pre-push"):
            (global_dir / hook).write_text("#!/bin/sh\nother-tool\n")
        with self._patch_dirs(global_dir, None):
            assert _check_git_hooks().ok is False

    def test_fail_on_stale_hook(self, tmp_path):
        """A pre-1.53 hook carries the marker but the pre-worktree-fix template."""
        (global_dir := tmp_path / "g").mkdir()
        (global_dir / "pre-commit").write_text(_legacy_hook("pre-commit"))
        (global_dir / "pre-push").write_text(_current_hook("pre-push"))
        with self._patch_dirs(global_dir, None):
            check = _check_git_hooks()
        assert check.ok is False
        assert "pre-commit" in check.detail and "pre-push" not in check.detail

    @pytest.mark.parametrize(
        ("global_state", "system_state", "expected_ok"),
        [
            # A global core.hooksPath out-ranks the system one, so when both are
            # configured only the global hook decides.
            ("current", "legacy", True),
            ("legacy", "current", False),
            (None, "current", True),
            (None, "legacy", False),
        ],
    )
    def test_only_the_configured_scope_that_wins_decides(
        self, tmp_path, global_state, system_state, expected_ok
    ):
        render = {"current": _current_hook, "legacy": _legacy_hook}
        dirs = {}
        for name, state in (("g", global_state), ("s", system_state)):
            if state is None:
                dirs[name] = None
                continue
            (directory := tmp_path / name).mkdir()
            for hook in ("pre-commit", "pre-push"):
                (directory / hook).write_text(render[state](hook))
            dirs[name] = directory
        with self._patch_dirs(dirs["g"], dirs["s"]):
            assert _check_git_hooks().ok is expected_ok

    def test_leftover_hooks_in_the_default_dir_are_ignored(self, tmp_path):
        """The directory ggshield installs into is not the one git reads unless
        core.hooksPath says so. Reading it let stale leftovers fail a healthy
        machine, and current leftovers pass a stale one."""
        (default_global := tmp_path / "default-global").mkdir()
        (system_dir := tmp_path / "s").mkdir()
        for hook in ("pre-commit", "pre-push"):
            (default_global / hook).write_text(_legacy_hook(hook))
            (system_dir / hook).write_text(_current_hook(hook))
        with self._patch_dirs(None, system_dir), patch(
            "ggshield.cmd.install.get_default_global_hook_dir_path",
            return_value=default_global,
        ):
            assert _check_git_hooks().ok is True


class TestCheckScopes:
    def test_none_scopes_fails(self):
        checks = _check_scopes(None, plugin_installed=False)
        assert len(checks) == 1 and checks[0].ok is False

    def test_scan_and_honeytoken_reported(self):
        checks = _check_scopes(["scan"], plugin_installed=False)
        by_name = {c.name: c.ok for c in checks}
        assert by_name["Scope `scan`"] is True
        assert by_name["Scope `honeytokens:write`"] is False

    def test_ai_discover_scope_reported(self):
        checks = _check_scopes(["scan"], plugin_installed=False)
        by_name = {c.name: c.ok for c in checks}
        assert by_name["Scope `ai-discover:send`"] is False
        checks = _check_scopes(["scan", "ai-discover:send"], plugin_installed=False)
        by_name = {c.name: c.ok for c in checks}
        assert by_name["Scope `ai-discover:send`"] is True

    def test_endpoint_scope_only_with_plugin(self):
        without = _check_scopes(["scan"], plugin_installed=False)
        assert not any("endpoints:send" in c.name for c in without)
        with_plugin = _check_scopes(["scan", "endpoints:send"], plugin_installed=True)
        endpoint = [c for c in with_plugin if "endpoints:send" in c.name]
        assert endpoint and endpoint[0].ok is True


class TestPluginChecks:
    def test_is_plugin_installed_true(self):
        registry = MagicMock()
        registry.get_plugin.return_value = MagicMock()
        with patch(f"{BASE}.load_plugin_registry", return_value=registry):
            assert _is_plugin_installed() is True

    def test_is_plugin_installed_false_no_registry(self):
        with patch(f"{BASE}.load_plugin_registry", return_value=None):
            assert _is_plugin_installed() is False

    def test_is_plugin_installed_false_not_registered(self):
        registry = MagicMock()
        registry.get_plugin.return_value = None
        with patch(f"{BASE}.load_plugin_registry", return_value=registry):
            assert _is_plugin_installed() is False

    def test_native_loads_ok(self):
        registry = MagicMock()
        registry.get_plugin.return_value = MagicMock(
            metadata=MagicMock(version="1.2.3")
        )
        native = MagicMock()
        with patch(f"{BASE}.load_plugin_registry", return_value=registry), patch(
            f"{BASE}.import_module", return_value=native
        ):
            check = _check_plugin_native()
        assert check.ok is True
        assert "1.2.3" in check.detail
        native.Scanner.assert_called_once()

    def test_native_load_failure_reported(self):
        registry = MagicMock()
        registry.get_plugin.return_value = MagicMock(
            metadata=MagicMock(version="1.2.3")
        )
        with patch(f"{BASE}.load_plugin_registry", return_value=registry), patch(
            f"{BASE}.import_module", side_effect=ImportError("bad arch")
        ):
            check = _check_plugin_native()
        assert check.ok is False
        assert "bad arch" in check.detail


class TestCheckGitHooksPrecedence:
    def test_ok_when_no_shadow(self):
        with patch(f"{BASE}.get_shadowing_hooks_path", return_value=None):
            assert _check_git_hooks_precedence().ok is True

    def test_fail_when_shadowed(self):
        shadow = Path("/repo/.husky/_")
        with patch(f"{BASE}.get_shadowing_hooks_path", return_value=shadow):
            check = _check_git_hooks_precedence()
        assert check.ok is False
        # Use the rendered path (backslashes on Windows) so the assertion is portable.
        assert str(shadow) in check.detail


PROBE = "ggshield.verticals.ai.probe"

# Stands in for an installed hook: reports what it is told to on stderr.
_FAKE_HOOK = """
import json, os, sys
event = json.load(sys.stdin)
for step in json.loads(os.environ["FAKE_STEPS"]):
    step["id"] = os.environ["GGSHIELD_AI_HOOK_PROBE"]
    print("ggshield-probe: " + json.dumps(step), file=sys.stderr)
"""


class TestProbe:
    @pytest.mark.parametrize("agent", ["claude-code", "codex", "copilot", "cursor"])
    def test_the_probe_event_is_a_prompt_of_its_agent(self, agent, tmp_path):
        """Each agent's probe event is detected as that agent and scanned as a prompt."""
        from ggshield.verticals.ai.hooks import parse_hook_input
        from ggshield.verticals.ai.models import EventType
        from ggshield.verticals.ai.probe import probe_event

        payload = parse_hook_input(json.dumps(probe_event(agent, str(tmp_path))))[-1]
        assert payload.agent.name == agent
        assert payload.event_type == EventType.USER_PROMPT
        assert "ggshield machine doctor" in payload.content

    def test_the_vibe_probe_event_is_a_shell_command(self, tmp_path):
        from ggshield.verticals.ai.hooks import parse_hook_input
        from ggshield.verticals.ai.probe import probe_event

        payload = parse_hook_input(json.dumps(probe_event("vibe", str(tmp_path))))[-1]
        assert payload.agent.name == "vibe"
        assert "ggshield machine doctor" in payload.content

    def _probe(self, monkeypatch, tmp_path, cli_fs_runner, steps):
        script = tmp_path / "hook.py"
        script.write_text(_FAKE_HOOK)
        monkeypatch.setenv("FAKE_STEPS", json.dumps(steps))
        command = f'"{sys.executable}" "{script}"'
        with patch(
            f"{PROBE}.are_hooks_installed_globally", return_value=(True, command)
        ), patch(f"{PROBE}.is_root", return_value=False):
            return cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--probe", "claude-code"]
            )

    def test_a_healthy_hook_passes_every_step(
        self, monkeypatch, tmp_path, cli_fs_runner: CliRunner
    ):
        result = self._probe(
            monkeypatch,
            tmp_path,
            cli_fs_runner,
            [
                {"step": "started", "implementation": "native", "version": "1.2.3"},
                {"step": "token", "source": "keyring"},
                {"step": "scanned"},
            ],
        )
        assert result.exit_code == 0, result.output
        assert "✓ Hook started: native hook, ggshield 1.2.3" in result.output
        assert "✓ Token read: from keyring" in result.output
        assert "✓ GitGuardian API reached and scanned the test event" in result.output
        assert "not that Claude Code runs it" in result.output

    def test_a_failure_stops_at_its_step(
        self, monkeypatch, tmp_path, cli_fs_runner: CliRunner
    ):
        result = self._probe(
            monkeypatch,
            tmp_path,
            cli_fs_runner,
            [
                {"step": "started", "implementation": "python", "version": "1.2.3"},
                {"step": "token", "source": "environment variable"},
                {"step": "failed", "error": "Invalid API key."},
            ],
        )
        assert result.exit_code == 1
        assert (
            "✗ GitGuardian API reached and scanned the test event: Invalid API key."
            in result.output
        )

    def test_a_hook_without_probe_support_says_so(
        self, monkeypatch, tmp_path, cli_fs_runner: CliRunner
    ):
        result = self._probe(monkeypatch, tmp_path, cli_fs_runner, [])
        assert result.exit_code == 1
        assert "✗ Hook started: the hook ran but reported no step" in result.output
        assert "without --probe support" in result.output

    def test_a_hook_failing_before_any_step_shows_its_error(
        self, tmp_path, cli_fs_runner: CliRunner
    ):
        """A config error stops the Python hook before it reports anything."""
        script = tmp_path / "hook.py"
        script.write_text("import sys; sys.exit('Error: invalid config.yaml')")
        with patch(
            f"{PROBE}.are_hooks_installed_globally",
            return_value=(True, f'"{sys.executable}" "{script}"'),
        ), patch(f"{PROBE}.is_root", return_value=False):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--probe", "cursor"]
            )
        assert result.exit_code == 1
        assert (
            "✗ Hook started: failed with exit code 1: Error: invalid config.yaml"
            in result.output
        )
        assert "machine setup" not in result.output

    @pytest.mark.skipif(os.name == "nt", reason="POSIX process group")
    def test_a_hanging_hook_is_killed_with_its_children(
        self, tmp_path, monkeypatch, cli_fs_runner: CliRunner
    ):
        """The timeout kills the whole group, so doctor returns instead of waiting
        on a child that still holds the pipes."""
        monkeypatch.setattr(f"{PROBE}.TIMEOUT_SECONDS", 1)
        with patch(
            f"{PROBE}.are_hooks_installed_globally",
            return_value=(True, "sleep 30 & sleep 30"),
        ), patch(f"{PROBE}.is_root", return_value=False):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--probe", "cursor"]
            )
        assert result.exit_code == 1
        assert "no answer within 1 s" in result.output

    def test_a_missing_hook_points_to_setup(self, cli_fs_runner: CliRunner):
        with patch(
            f"{PROBE}.are_hooks_installed_globally", return_value=(False, None)
        ), patch(f"{PROBE}.is_root", return_value=False):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--probe", "cursor"]
            )
        assert result.exit_code == 1
        assert "No ggshield hook in Cursor's settings" in result.output
        assert "ggshield machine setup" in result.output

    def test_root_is_told_it_probes_its_own_hook(
        self, monkeypatch, tmp_path, cli_fs_runner: CliRunner
    ):
        script = tmp_path / "hook.py"
        script.write_text(_FAKE_HOOK)
        monkeypatch.setenv("FAKE_STEPS", json.dumps([{"step": "scanned"}]))
        with patch(
            f"{PROBE}.are_hooks_installed_globally",
            return_value=(True, f'"{sys.executable}" "{script}"'),
        ), patch(f"{PROBE}.is_root", return_value=True):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--probe", "cursor"]
            )
        assert "this probes root's own hook" in result.output
        assert "Run it as each user" in result.output
