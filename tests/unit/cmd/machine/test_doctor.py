import json
import os
import re
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import click
import pytest
from click.testing import CliRunner
from pygitguardian.models import APITokensResponse, HealthCheckResponse

from ggshield.__main__ import cli
from ggshield.cmd.machine.doctor import (
    Check,
    _check_ai_hooks,
    _check_auth_and_scopes,
    _check_git_hooks,
    _check_git_hooks_precedence,
    _check_plugin_native,
    _check_scopes,
    _is_plugin_installed,
)
from ggshield.core.dirs import get_cache_dir
from ggshield.core.errors import GIT_INSTALL_HINT
from ggshield.verticals.ai.agents import Cursor, Vibe
from ggshield.verticals.ai.hooks import AIHookScanner
from ggshield.verticals.ai.installation import install_hooks
from ggshield.verticals.ai.models import EventType, HookPayload, Tool
from ggshield.verticals.ai.verify import load_pending
from ggshield.verticals.honeytoken.targets import Target
from tests.unit.cmd.machine.test_setup import _current_hook, _legacy_hook, fake_root
from tests.unit.conftest import assert_invoke_ok
from tests.unit.verticals.ai.test_hooks import _scanner_per_document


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


class TestDoctorVerify:
    """`machine doctor --verify`, with the real hook code answering in a thread."""

    @pytest.fixture(autouse=True)
    def not_root(self):
        with patch("ggshield.verticals.ai.verify.is_root", return_value=False):
            yield

    @pytest.fixture(autouse=True)
    def codex_app_server(self):
        """The `codex app-server` command doctor runs; None means no codex installed."""
        with patch(
            "ggshield.verticals.ai.verify._codex_app_server_command",
            return_value=None,
        ) as command:
            yield command

    @staticmethod
    def _hook_scans(make_payload) -> threading.Thread:
        """Once doctor's check is pending, scan `make_payload(code)` as the hook would."""

        def hook() -> None:
            deadline = time.monotonic() + 10
            while (check := load_pending()) is None and time.monotonic() < deadline:
                time.sleep(0.01)
            if check:
                AIHookScanner(_scanner_per_document())._scan_contents(
                    [make_payload(check.code)]
                )

        thread = threading.Thread(target=hook)
        thread.start()
        return thread

    def test_a_prompt_holding_the_code_verifies(self, cli_fs_runner: CliRunner):
        def prompt(code: str) -> HookPayload:
            return HookPayload(
                event_type=EventType.USER_PROMPT,
                tool=None,
                content=code,
                identifier="prompt",
                agent=Cursor(),
                raw={},
            )

        thread = self._hook_scans(prompt)
        result = cli_fs_runner.invoke(
            cli, ["machine", "doctor", "--verify", "cursor", "--timeout", "10"]
        )
        thread.join()

        assert_invoke_ok(result)
        assert re.search(r"send:\s+ggshield-check-[0-9a-f]{8}\n", result.output)
        assert "Cursor ran the ggshield hook at" in result.output
        assert "(user_prompt event)" in result.output
        assert "GitGuardian scanned the message" in result.output
        assert list(get_cache_dir().glob("ai_hook_verify*")) == []

    def test_vibe_reads_a_file_holding_the_code(self, cli_fs_runner: CliRunner):
        def read(code: str) -> HookPayload:
            path = next(
                path
                for path in Path(tempfile.gettempdir()).glob("ggshield-verify-*.txt")
                if code in path.read_text()
            )
            return HookPayload(
                event_type=EventType.PRE_TOOL_USE,
                tool=Tool.READ,
                content="",
                identifier=str(path),
                agent=Vibe(),
                raw={},
            )

        thread = self._hook_scans(read)
        result = cli_fs_runner.invoke(
            cli, ["machine", "doctor", "--verify", "vibe", "--timeout", "10"]
        )
        thread.join()

        assert_invoke_ok(result)
        path = re.search(r"Read the file (\S+)", result.output).group(1)
        assert "GitGuardian scanned the file" in result.output
        assert not Path(path).exists()

    def test_no_scan_times_out_with_likely_causes(self, cli_fs_runner: CliRunner):
        with patch("ggshield.verticals.ai.verify.POLL_INTERVAL_SECONDS", 0.05):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--verify", "codex", "--timeout", "1"]
            )

        assert result.exit_code == 1, result.output
        assert "No matching hook scan within 1 s." in result.output
        assert "Codex has not approved or trusted the ggshield hook" in result.output
        assert list(get_cache_dir().glob("ai_hook_verify*")) == []

    def test_root_is_refused(self, cli_fs_runner: CliRunner):
        """The hook runs as the user and trusts only that user's files, so a check
        started as root could never pass."""
        with patch("ggshield.verticals.ai.verify.is_root", return_value=True):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--verify", "codex", "--timeout", "1"]
            )

        assert result.exit_code == 1, result.output
        assert "not as root" in result.output
        assert "ggshield-check-" not in result.output

    def test_an_unwritable_cache_folder_fails_at_once(self, cli_fs_runner: CliRunner):
        """GIVEN a cache folder that cannot hold the pending code
        WHEN --verify starts
        THEN it fails with that reason instead of waiting and blaming the agent."""
        with patch("ggshield.verticals.ai.verify.write_private_json"):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--verify", "codex", "--timeout", "60"]
            )

        assert result.exit_code == 1, result.output
        assert "Could not write" in result.output
        assert "Waiting for" not in result.output


# Answers `initialize` and `hooks/list` like `codex app-server`, one JSON message per
# line. argv[1] is the hooks/list reply, null to never answer it, or "launcher" to
# never answer while a child process keeps stdout open, like an npm launcher.
FAKE_CODEX_APP_SERVER = """
import json, subprocess, sys
reply = json.loads(sys.argv[1])
if reply == "launcher":
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    reply = None
for line in sys.stdin:
    request = json.loads(line)
    if request.get("id") == 1:
        print(json.dumps({"id": 1, "result": {}}), flush=True)
    elif request.get("id") == 2 and reply is not None:
        print(json.dumps({"method": "configWarning", "params": {}}), flush=True)
        # A server request may reuse the client's id: it is not the reply.
        print(json.dumps({"id": 2, "method": "ping", "params": {}}), flush=True)
        print(json.dumps(dict(reply, id=2)), flush=True)
"""


def _codex_hook(
    event: str,
    status: str,
    command: str = "ggshield secret scan ai-hook",
    enabled: bool = True,
):
    return {
        "eventName": event,
        "command": command,
        "trustStatus": status,
        "enabled": enabled,
    }


class TestDoctorVerifyCodexTrust:
    """`machine doctor --verify codex` reports Codex's trust status of the ggshield hook."""

    @pytest.fixture(autouse=True)
    def not_root(self):
        with patch("ggshield.verticals.ai.verify.is_root", return_value=False), patch(
            "ggshield.verticals.ai.verify.POLL_INTERVAL_SECONDS", 0.05
        ):
            yield

    @staticmethod
    def _verify(cli_fs_runner: CliRunner, tmp_path: Path, reply) -> str:
        """Run --verify codex against a fake app-server; no hook scan, so it times out."""
        script = tmp_path / "fake_codex_app_server.py"
        script.write_text(FAKE_CODEX_APP_SERVER)
        with patch(
            "ggshield.verticals.ai.verify._codex_app_server_command",
            return_value=[sys.executable, str(script), json.dumps(reply)],
        ), patch("ggshield.verticals.ai.verify.CODEX_TRUST_TIMEOUT_SECONDS", 2):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--verify", "codex", "--timeout", "1"]
            )
        # The trust report never replaces the verify result.
        assert result.exit_code == 1, result.output
        assert "No matching hook scan within 1 s." in result.output
        return result.output

    def test_untrusted_and_modified_handlers_point_to_hooks_review(
        self, cli_fs_runner: CliRunner, tmp_path: Path
    ):
        """GIVEN Codex lists a ggshield handler it never trusted, one whose command
        changed since it was trusted (a reinstall moved ggshield), and a trusted one
        the user turned off
        WHEN --verify codex starts
        THEN doctor names them and points the user to /hooks."""
        output = self._verify(
            cli_fs_runner,
            tmp_path,
            {
                "result": {
                    "data": [
                        {
                            "hooks": [
                                _codex_hook("userPromptSubmit", "modified"),
                                _codex_hook("preToolUse", "untrusted"),
                                _codex_hook("postToolUse", "trusted"),
                                _codex_hook("stop", "someNewStatus"),
                                _codex_hook("preCompact", "trusted", enabled=False),
                                _codex_hook("sessionStart", "untrusted", "other.sh"),
                            ]
                        }
                    ]
                }
            },
        )

        assert (
            "Codex skips the ggshield hook: userPromptSubmit (modified), preToolUse"
            " (untrusted), stop (someNewStatus), preCompact (disabled). Open Codex"
            " and type /hooks"
        ) in output
        assert "sessionStart" not in output
        assert output.index("/hooks") < output.index("Waiting for Codex")

    def test_trusted_and_managed_handlers_need_nothing(
        self, cli_fs_runner: CliRunner, tmp_path: Path
    ):
        output = self._verify(
            cli_fs_runner,
            tmp_path,
            {
                "result": {
                    "data": [
                        {"hooks": [_codex_hook("userPromptSubmit", "trusted")]},
                        {"hooks": [_codex_hook("preToolUse", "managed")]},
                    ]
                }
            },
        )

        assert "Codex trusts the ggshield hook" in output
        assert "/hooks" not in output

    def test_no_ggshield_handler_is_reported_with_codex_load_problems(
        self, cli_fs_runner: CliRunner, tmp_path: Path
    ):
        """GIVEN Codex cannot parse hooks.json, so it lists no ggshield handler
        WHEN --verify codex starts
        THEN doctor shows the warnings and errors Codex gives as the cause."""
        output = self._verify(
            cli_fs_runner,
            tmp_path,
            {
                "result": {
                    "data": [
                        {
                            "hooks": [_codex_hook("stop", "trusted", "x.sh")],
                            "warnings": ["failed to parse hooks config hooks.json"],
                            "errors": [{"path": "config.toml", "message": "bad key"}],
                        }
                    ]
                }
            },
        )

        assert "Codex lists no ggshield hook for" in output
        assert "    failed to parse hooks config hooks.json\n    bad key\n" in output

    @pytest.mark.parametrize(
        ("reply", "reason"),
        [
            pytest.param(None, "`codex app-server` did not answer", id="no-answer"),
            pytest.param(
                "launcher", "`codex app-server` did not answer", id="launcher-child"
            ),
            pytest.param(
                {"result": {"data": [{"hooks": ["ggshield"]}]}},
                "unexpected answer",
                id="hook-not-an-object",
            ),
            pytest.param(
                {"error": {"code": -32601, "message": "unknown method hooks/list"}},
                "unknown method hooks/list",
                id="error",
            ),
            pytest.param(
                {"result": {"data": "oops"}}, "unexpected answer", id="bad-shape"
            ),
        ],
    )
    def test_a_failed_call_is_reported_and_verify_goes_on(
        self, cli_fs_runner: CliRunner, tmp_path: Path, reply, reason: str
    ):
        start = time.monotonic()
        output = self._verify(cli_fs_runner, tmp_path, reply)

        # 2 s trust timeout plus 1 s verify, never the launcher child's 10 s.
        assert time.monotonic() - start < 7
        assert f"Could not ask Codex whether it trusts the ggshield hook: {reason}" in (
            output
        )
        assert "Waiting for Codex" in output

    def test_trust_is_checked_before_the_code_is_pending(
        self, cli_fs_runner: CliRunner
    ):
        """The Codex call can take seconds: it must not run down the hook's window."""

        def trust():
            assert load_pending() is None
            return [("userPromptSubmit", "trusted")], []

        with patch(
            "ggshield.verticals.ai.verify.codex_hook_trust", side_effect=trust
        ) as m_trust:
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--verify", "codex", "--timeout", "1"]
            )

        m_trust.assert_called_once()
        assert "Codex trusts the ggshield hook" in result.output

    def test_codex_missing_is_reported(self, cli_fs_runner: CliRunner):
        with patch(
            "ggshield.verticals.ai.verify._codex_app_server_command", return_value=None
        ):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--verify", "codex", "--timeout", "1"]
            )

        assert "codex is not on the PATH" in result.output
        assert "No matching hook scan within 1 s." in result.output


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


def _lines(check: Check) -> list:
    return [click.unstyle(line) for line in check.lines]


@pytest.fixture(autouse=True)
def hook_command(monkeypatch) -> None:
    # The real one derives from argv[0], which names pytest, not ggshield.
    monkeypatch.setattr(
        "ggshield.verticals.ai.installation.build_hook_command",
        lambda: "ggshield secret scan ai-hook",
    )


@pytest.fixture
def home(monkeypatch, tmp_path) -> Path:
    monkeypatch.setattr(f"{BASE}.is_root", lambda: False)
    monkeypatch.delenv("VIBE_HOME", raising=False)
    home = Path(os.environ["GG_USER_HOME_DIR"])
    home.mkdir(parents=True, exist_ok=True)
    (project := tmp_path / "project").mkdir()
    monkeypatch.chdir(project)
    return home


class TestCheckAiHooks:
    def test_none_detected_is_ok(self, home):
        check = _check_ai_hooks()
        assert (check.ok, check.detail) == (True, "no AI coding assistants detected")

    def test_all_configured_is_ok(self, home):
        install_hooks("claude-code", mode="global")

        check = _check_ai_hooks()

        assert check.ok is True
        assert check.detail == (
            "configured = in the agent's settings; "
            "run `ggshield machine doctor --verify <agent>` to prove an agent runs it"
        )
        assert _lines(check) == ["✓ Claude Code  configured"]

    def test_each_agent_gets_its_own_line(self, home):
        install_hooks("claude-code", mode="global")
        install_hooks("cursor", mode="global")
        cursor = home / ".cursor" / "hooks.json"
        config = json.loads(cursor.read_text())
        del config["hooks"]["beforeSubmitPrompt"]
        cursor.write_text(json.dumps(config))
        kiro = home / ".kiro" / "hooks" / "ggshield.json"
        kiro.parent.mkdir(parents=True)
        kiro.write_text(
            json.dumps(
                {
                    "hooks": [
                        {"trigger": t, "action": {"command": "lint"}}
                        for t in ("UserPromptSubmit", "PreToolUse", "PostToolUse")
                    ]
                }
            )
        )

        check = _check_ai_hooks()

        assert check.ok is False
        assert _lines(check) == [
            "✓ Claude Code  configured",
            "! Cursor  partial: beforeSubmitPrompt missing. "
            "Run: ggshield machine setup",
            "✗ Kiro  not configured: another command holds the hook slot "
            f"(UserPromptSubmit, PreToolUse, PostToolUse) in {kiro}, remove it. "
            "Run: ggshield machine setup",
        ]

    def test_project_that_disables_hooks_fails(self, home):
        install_hooks("claude-code", mode="global")
        Path(".claude").mkdir()
        Path(".claude", "settings.json").write_text('{"disableAllHooks": true}')

        check = _check_ai_hooks()

        assert check.ok is False
        assert _lines(check) == [
            "✓ Claude Code  configured",
            "!   hooks do not run: "
            f"{Path('.claude', 'settings.json')} sets disableAllHooks",
        ]

    def test_codex_hook_awaiting_approval_is_a_hint(self, home):
        install_hooks("codex", mode="global")

        check = _check_ai_hooks()

        assert check.ok is True
        assert _lines(check) == [
            "✓ Codex  configured",
            "!   hint: Codex may need you to approve the hook: "
            "open Codex and type /hooks",
        ]

    def test_project_only_install_is_reported(self, home):
        (home / ".claude").mkdir()
        install_hooks("claude-code", mode="local")

        check = _check_ai_hooks()

        assert check.ok is False
        assert _lines(check) == [
            "✗ Claude Code  not configured. Run: ggshield machine setup",
            f"✓   this project ({Path('.claude', 'settings.json')}): configured",
        ]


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
        assert _lines(check) == [
            "alice:",
            "  ✓ Claude Code  configured",
            "bob:",
            "  ✗ Codex  not configured",
        ]
        assert "as root" in check.fix

    def test_ok_when_every_user_is_covered(self, tmp_path, monkeypatch):
        alice = self._user(
            tmp_path, monkeypatch, "alice", os.getuid() + 1, ".claude", True
        )
        fake_root(monkeypatch, BASE, [alice])

        check = _check_ai_hooks()

        assert check.ok is True
        assert _lines(check) == ["alice:", "  ✓ Claude Code  configured"]

    def test_a_user_that_disables_hooks_fails(self, tmp_path, monkeypatch):
        alice = self._user(
            tmp_path, monkeypatch, "alice", os.getuid() + 1, ".claude", True
        )
        settings = alice.home / ".claude" / "settings.json"
        config = json.loads(settings.read_text())
        settings.write_text(json.dumps({**config, "disableAllHooks": True}))
        fake_root(monkeypatch, BASE, [alice])

        check = _check_ai_hooks()

        assert check.ok is False
        assert _lines(check) == [
            "alice:",
            "  ✓ Claude Code  configured",
            f"  !   hooks do not run: {settings} sets disableAllHooks",
        ]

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
        assert _lines(check)[:2] == ["alice:", "  ✓ Claude Code  configured"]
        assert _lines(check)[2].startswith("carol: could not check (")


def _raise(error: Exception):
    raise error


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
