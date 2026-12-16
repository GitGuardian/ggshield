import json
import os
import re
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import click
import filelock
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
from ggshield.core.dirs import get_cache_dir
from ggshield.core.errors import GIT_INSTALL_HINT
from ggshield.verticals.ai.agents import AGENTS, Cursor, Vibe
from ggshield.verticals.ai.cache import write_private_json
from ggshield.verticals.ai.hooks import AIHookScanner
from ggshield.verticals.ai.installation import install_hooks
from ggshield.verticals.ai.models import EventType, HookPayload, Tool
from ggshield.verticals.ai.status import describe, read_status, record_run
from ggshield.verticals.ai.verify import (
    LOCK_FILENAME,
    PENDING_FILENAME,
    load_pending,
)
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
        assert list(get_cache_dir().glob("ai_hook_verify*.json")) == []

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
        assert list(get_cache_dir().glob("ai_hook_verify*.json")) == []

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

    def test_a_second_check_is_refused_while_one_runs(self, cli_fs_runner: CliRunner):
        """GIVEN a --verify check still running, which holds the verify lock
        WHEN another one starts
        THEN it is refused at once, and leaves the running check's files alone."""
        cache_dir = get_cache_dir()
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / PENDING_FILENAME).write_text("running check")

        with filelock.FileLock(cache_dir / LOCK_FILENAME):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--verify", "codex", "--timeout", "1"]
            )

        assert result.exit_code == 1, result.output
        assert "Another --verify check is already running" in result.output
        assert "Waiting for" not in result.output
        assert (cache_dir / PENDING_FILENAME).read_text() == "running check"

    def test_a_code_left_by_a_killed_run_does_not_block(self, cli_fs_runner: CliRunner):
        """GIVEN an unexpired code left behind by a run that died without cleaning up
        WHEN a new check starts
        THEN it runs, as the dead run no longer holds the lock."""
        write_private_json(
            get_cache_dir() / PENDING_FILENAME,
            {
                "code": "ggshield-check-0011aabb",
                "agent": "cursor",
                "events": ["user_prompt"],
                "expires_at": time.time() + 600,
            },
        )

        with patch("ggshield.verticals.ai.verify.POLL_INTERVAL_SECONDS", 0.05):
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--verify", "codex", "--timeout", "1"]
            )

        assert result.exit_code == 1, result.output
        assert "Waiting for Codex" in result.output
        assert "No matching hook scan within 1 s." in result.output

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

    def test_managed_handlers_are_named_as_managed(
        self, cli_fs_runner: CliRunner, tmp_path: Path
    ):
        """GIVEN root setup put the hook in requirements.toml
        WHEN --verify codex starts
        THEN doctor says Codex trusts it by policy."""
        hooks = [_codex_hook(event, "managed") for event in ("preToolUse", "stop")]
        output = self._verify(
            cli_fs_runner, tmp_path, {"result": {"data": [{"hooks": hooks}]}}
        )

        assert "Codex trusts the ggshield hook: it is managed by policy" in output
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

    def test_scope_checks_name_the_plan_or_role_that_grants_them(self):
        checks = _check_scopes(["scan"], plugin_installed=True)
        by_name = {c.name: c for c in checks}
        honeytoken = by_name["Scope `honeytokens:write`"]
        assert "Manager" in honeytoken.detail
        assert "auth login --scopes honeytokens:write" in honeytoken.fix
        assert "honeytoken product" in honeytoken.fix
        # `auth login` keeps a valid token, so every scope fix logs out first
        assert all("ggshield auth logout" in c.fix for c in checks if not c.ok)
        assert "every plan" in by_name["Scope `ai-discover:send`"].detail
        assert "Growth or Enterprise" in by_name["Scope `endpoints:send`"].detail
        assert not any("Business" in c.detail + c.fix for c in checks)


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

    def test_probe_and_verify_together_are_refused(self, cli_fs_runner: CliRunner):
        with patch("ggshield.cmd.machine.doctor.run_probe") as run_probe, patch(
            "ggshield.cmd.machine.doctor.run_verify"
        ) as run_verify:
            result = cli_fs_runner.invoke(
                cli, ["machine", "doctor", "--probe", "cursor", "--verify", "cursor"]
            )
        assert result.exit_code == 2
        assert "Use --verify or --probe, not both." in result.output
        run_probe.assert_not_called()
        run_verify.assert_not_called()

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
