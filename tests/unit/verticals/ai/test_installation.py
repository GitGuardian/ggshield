import contextlib
import json
import ntpath
import os
import posixpath
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import click
import pytest
from packaging.version import Version


if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from ggshield.core.errors import UnexpectedError
from ggshield.verticals.ai.agents import Claude, Codex, Copilot, Cursor, Vibe
from ggshield.verticals.ai.installation import (
    AgentHookStatus,
    InstallationStats,
    _fill_dict,
    ai_hook_posture,
    are_hooks_installed_globally,
    build_hook_command,
    format_hook_status,
    hook_file_status,
    install_hooks,
    install_managed_hooks,
)


def _locator(
    candidates: List[Dict[str, Any]], template: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    """Locator that finds an object containing 'ggshield' or '<COMMAND>' in any value."""
    for obj in candidates:
        if isinstance(obj, dict):
            for v in obj.values():
                if "ggshield" in str(v) or "<COMMAND>" in str(v):
                    return obj
    return None


COMMAND = "ggshield secret scan ai-hook"


class TestFillDict:
    def test_empty_dict_fills_with_template_scalars(self):
        """Starting from an empty dict, scalar template entries are added."""
        config: Dict[str, Any] = {}
        template = {"a": 1, "b": "hello"}
        expected = {"a": 1, "b": "hello"}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=False, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(added=0, already_present=0)

    def test_empty_dict_fills_with_nested_dict(self):
        """Starting from an empty dict, nested dict template is merged recursively."""
        config: Dict[str, Any] = {}
        template = {"level1": {"level2": "x"}}
        expected = {"level1": {"level2": "x"}}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=False, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(added=0, already_present=0)

    def test_adding_keys_does_not_touch_existing(self):
        """Adding template keys leaves other existing keys unchanged."""
        config = {"other": 42, "nested": {"keep": True}}
        template = {"a": 1}
        expected = {"other": 42, "nested": {"keep": True}, "a": 1}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=False, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(added=0, already_present=0)

    def test_nested_dict_merges_without_overwriting_existing(self):
        """Nested template dict merges into existing nested dict, leaving existing keys."""
        config = {"level1": {"existing": 1}}
        template = {"level1": {"new": 2}}
        expected = {"level1": {"existing": 1, "new": 2}}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=False, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(added=0, already_present=0)

    def test_command_placeholder_replaced_by_command(self):
        """Template value '<COMMAND>' is replaced by the given command string."""
        config: Dict[str, Any] = {}
        template = {"cmd": "<COMMAND>"}
        expected = {"cmd": COMMAND}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=False, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(added=1, already_present=0, missing=[""])

    def test_overwrite_false_leaves_existing_scalar(self):
        """When overwrite is False, existing scalar value is left unchanged."""
        config = {"a": "existing"}
        template = {"a": "new"}
        expected = {"a": "existing"}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=False, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(added=0, already_present=0)

    def test_overwrite_true_replaces_existing_scalar(self):
        """When overwrite is True, existing scalar value is replaced by template."""
        config = {"a": "existing"}
        template = {"a": "new"}
        expected = {"a": "new"}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=True, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(added=0, already_present=0)

    def test_list_no_match_appends_new_object(self):
        """When locator finds no match in list, a new object is appended and filled."""
        config: Dict[str, Any] = {}
        template = {"hooks": [{"command": "<COMMAND>"}]}
        expected = {"hooks": [{"command": COMMAND}]}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=False, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(added=1, already_present=0, missing=["hooks"])

    def test_list_match_found_updates_existing_object_overwrite_true(self):
        """When locator finds a match in list, that object is updated (overwrite True)."""
        config = {"hooks": [{"command": "ggshield already"}]}
        template = {"hooks": [{"command": "<COMMAND>"}]}
        expected = {"hooks": [{"command": COMMAND}]}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=True, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(
            added=1, already_present=1, command="ggshield already", configured=["hooks"]
        )

    def test_list_match_found_leaves_existing_object_overwrite_false(self):
        """When locator finds a match in list and overwrite is False, existing value is kept."""
        config = {"hooks": [{"command": "ggshield already"}]}
        template = {"hooks": [{"command": "<COMMAND>"}]}
        expected = {"hooks": [{"command": "ggshield already"}]}
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=False, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(
            added=0, already_present=1, command="ggshield already", configured=["hooks"]
        )

    def test_multiple_lists(self):
        config = {
            "hooks": {
                "hook1": [{"command": "ggshield already"}],
                "hook2": [{"command": "other"}],
                "hook3": [],
            }
        }
        template = {
            "hooks": {
                "hook1": [{"command": "<COMMAND>"}],
                "hook2": [{"command": "<COMMAND>"}],
                "hook3": [{"command": "<COMMAND>"}],
            }
        }
        expected = {
            "hooks": {
                "hook1": [{"command": "ggshield already"}],
                "hook2": [{"command": "other"}, {"command": COMMAND}],
                "hook3": [{"command": COMMAND}],
            }
        }
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config, template, COMMAND, overwrite=False, stats=stats, locator=_locator
        )
        assert config == expected
        assert stats == InstallationStats(
            added=2,
            already_present=1,
            command="ggshield already",
            configured=["hook1"],
            missing=["hook2", "hook3"],
        )

    def test_vanished_ggshield_command_is_repointed(self, tmp_path: Path):
        """GIVEN a hook pinned to a versioned bundle path an upgrade deleted
        WHEN the hooks are installed again
        THEN the command is repointed, instead of failing open on every prompt."""
        stale = f"{tmp_path / 'ggshield-1.53.0' / 'ggshield'} secret scan ai-hook"
        config = {"hooks": [{"command": stale}]}
        stats = _fill_dict(
            config,
            {"hooks": [{"command": "<COMMAND>"}]},
            COMMAND,
            overwrite=False,
            stats=InstallationStats(added=0, already_present=0),
            locator=_locator,
        )
        assert config == {"hooks": [{"command": COMMAND}]}
        # The dead command scanned nothing: its event was unprotected.
        assert stats == InstallationStats(
            added=1, already_present=1, command=stale, missing=["hooks"]
        )

    @pytest.mark.skipif(os.name == "nt", reason="creates a symlink")
    def test_versioned_path_to_the_same_binary_is_repointed(self, tmp_path: Path):
        """GIVEN a hook pinned to a still-valid versioned path
        WHEN the new command reaches that same binary through a launcher
        THEN the hook is migrated to the launcher before the next upgrade."""
        binary = tmp_path / "ggshield-1.53.0" / "ggshield"
        binary.parent.mkdir()
        binary.write_text("")
        launcher = tmp_path / "ggshield"
        launcher.symlink_to(binary)
        command = f"{launcher} secret scan ai-hook"
        versioned = f"{binary} secret scan ai-hook"
        config = {"hooks": [{"command": versioned}]}
        stats = _fill_dict(
            config,
            {"hooks": [{"command": "<COMMAND>"}]},
            command,
            overwrite=False,
            stats=InstallationStats(added=0, already_present=0),
            locator=_locator,
        )
        assert config == {"hooks": [{"command": command}]}
        assert stats == InstallationStats(
            added=1, already_present=1, command=versioned, configured=["hooks"]
        )

    def test_another_tool_command_is_left_alone(self, tmp_path: Path):
        """GIVEN a hook command running another tool, mentioning ggshield
        WHEN the hooks are installed again
        THEN it is kept: only the commands we wrote are ever repointed."""
        other = f"{tmp_path / 'other-scanner'} --ggshield-compat secret scan ai-hook"
        config = {"hooks": [{"command": other}]}
        _fill_dict(
            config,
            {"hooks": [{"command": "<COMMAND>"}]},
            COMMAND,
            overwrite=False,
            stats=InstallationStats(added=0, already_present=0),
            locator=_locator,
        )
        assert config["hooks"] == [{"command": other}]

    def test_another_tool_windows_command_is_left_alone(self):
        """GIVEN a Windows hook command running another tool, mentioning ggshield
        WHEN the hooks are installed again
        THEN it is kept: arguments mark a command as not ours on Windows too."""
        other = r"C:\Tools\other-scanner --ggshield-compat secret scan ai-hook"
        config = {"hooks": [{"command": other}]}
        with patch("ggshield.verticals.ai.installation.os.name", "nt"):
            _fill_dict(
                config,
                {"hooks": [{"command": "<COMMAND>"}]},
                COMMAND,
                overwrite=False,
                stats=InstallationStats(added=0, already_present=0),
                locator=_locator,
            )
        assert config["hooks"] == [{"command": other}]

    def test_non_command_scalar_is_not_an_existing_install(self):
        """A template scalar other than the command may contain "ggshield" (a hook
        name, say). It must not be mistaken for an existing installation."""
        config: Dict[str, Any] = {}
        template = {"hooks": [{"name": "ggshield-pre-tool", "command": "<COMMAND>"}]}
        stats = _fill_dict(
            config,
            template,
            COMMAND,
            overwrite=False,
            stats=InstallationStats(added=0, already_present=0),
            locator=_locator,
        )

        assert config == {"hooks": [{"name": "ggshield-pre-tool", "command": COMMAND}]}
        assert stats == InstallationStats(added=1, already_present=0, missing=["hooks"])

    def test_non_object_entries_are_ignored(self):
        """Settings files are hand-editable: a stray scalar in a hook list must not
        crash the merge."""
        config: Dict[str, Any] = {"hooks": ["stray", {"command": "other"}]}
        template = {"hooks": [{"command": "<COMMAND>"}]}
        stats = _fill_dict(
            config,
            template,
            COMMAND,
            overwrite=False,
            stats=InstallationStats(added=0, already_present=0),
            locator=_locator,
        )

        assert config["hooks"][0] == "stray"
        assert {"command": COMMAND} in config["hooks"]
        assert stats.added == 1

    def test_unmergeable_shape_raises_value_error(self):
        """A list key holding something other than a list cannot be merged into."""
        with pytest.raises(ValueError, match="expected a list of objects"):
            _fill_dict(
                {"hooks": "not-a-list"},
                {"hooks": [{"command": "<COMMAND>"}]},
                COMMAND,
                overwrite=False,
                stats=InstallationStats(added=0, already_present=0),
                locator=_locator,
            )

    def test_template_list_supports_multiple_elements(self):
        config: Dict[str, Any] = {}
        template = {
            "hooks": [
                {"name": "pre", "command": "<COMMAND>"},
                {"name": "post", "command": "<COMMAND>"},
            ]
        }
        stats = InstallationStats(added=0, already_present=0)
        stats = _fill_dict(
            config,
            template,
            COMMAND,
            overwrite=False,
            stats=stats,
            locator=lambda candidates, item: next(
                (
                    candidate
                    for candidate in candidates
                    if candidate.get("name") == item["name"]
                ),
                None,
            ),
        )
        assert config == {
            "hooks": [
                {"name": "pre", "command": COMMAND},
                {"name": "post", "command": COMMAND},
            ]
        }
        assert stats == InstallationStats(
            added=2, already_present=0, missing=["hooks", "hooks"]
        )


class TestFlavorSettingsProperties:
    """Unit tests for settings_path, settings_template, and settings_locate on each flavor."""

    def test_claude_settings_path(self):
        assert (
            Claude().settings_path("global")
            == Claude().settings_path("local")
            == Path(".claude") / "settings.json"
        )

    def test_claude_settings_template(self):
        assert isinstance(Claude().settings_template, dict)

    def test_claude_settings_locate_finds_by_matcher(self):
        claude = Claude()
        candidates = [
            {"matcher": ".*", "hooks": [{"command": "ggshield"}]},
            {"matcher": "Bash", "hooks": [{"command": "other"}]},
        ]
        template = {"matcher": ".*"}
        result = claude.settings_locate(candidates, template)
        assert result is candidates[0]

    def test_claude_settings_locate_no_matcher_finds_ggshield(self):
        claude = Claude()
        candidates = [
            {"type": "command", "command": "ggshield secret scan ai-hook"},
        ]
        template = {"type": "command", "command": "<COMMAND>"}
        result = claude.settings_locate(candidates, template)
        assert result is candidates[0]

    def test_claude_settings_locate_no_matcher_finds_placeholder(self):
        claude = Claude()
        candidates = [
            {"type": "command", "command": "<COMMAND>"},
        ]
        template = {"type": "command", "command": "<COMMAND>"}
        result = claude.settings_locate(candidates, template)
        assert result is candidates[0]

    def test_claude_settings_locate_no_match_returns_none(self):
        claude = Claude()
        candidates = [
            {"matcher": "Bash", "hooks": []},
        ]
        template = {"matcher": ".*"}
        assert claude.settings_locate(candidates, template) is None

    def test_claude_settings_locate_no_matcher_no_match_returns_none(self):
        claude = Claude()
        candidates = [
            {"type": "command", "command": "other-tool"},
        ]
        template = {"type": "command", "command": "<COMMAND>"}
        assert claude.settings_locate(candidates, template) is None

    def test_cursor_settings_path(self):
        assert (
            Cursor().settings_path("global")
            == Cursor().settings_path("local")
            == Path(".cursor") / "hooks.json"
        )

    def test_cursor_settings_template(self):
        assert isinstance(Cursor().settings_template, dict)

    def test_cursor_settings_locate_finds_ggshield(self):
        cursor = Cursor()
        candidates = [
            {"command": "other-tool"},
            {"command": "ggshield secret scan ai-hook"},
        ]
        template = {"command": "<COMMAND>"}
        result = cursor.settings_locate(candidates, template)
        assert result is candidates[1]

    def test_cursor_settings_locate_finds_placeholder(self):
        cursor = Cursor()
        candidates = [{"command": "<COMMAND>"}]
        template = {"command": "<COMMAND>"}
        result = cursor.settings_locate(candidates, template)
        assert result is candidates[0]

    def test_cursor_settings_locate_no_match_returns_none(self):
        cursor = Cursor()
        candidates = [{"command": "other-tool"}]
        template = {"command": "<COMMAND>"}
        assert cursor.settings_locate(candidates, template) is None

    def test_copilot_settings_path(self):
        assert (
            Copilot().settings_path("local") == Path(".github") / "hooks" / "hooks.json"
        )
        assert (
            Copilot().settings_path("global")
            == Path(".copilot") / "hooks" / "hooks.json"
        )

    def test_codex_settings_path(self):
        assert (
            Codex().settings_path("global")
            == Codex().settings_path("local")
            == Path(".codex") / "hooks.json"
        )

    def test_codex_settings_template(self):
        assert isinstance(Codex().settings_template, dict)

    def test_codex_warns_about_the_hook_review(self):
        """Codex does not run a hook until it is approved, in either scope."""
        for mode in ("local", "global"):
            warning = Codex().post_install_warning(mode)
            assert warning is not None and "codex" in warning

    def test_vibe_settings_path_and_format(self, tmp_path: Path):
        with patch(
            "ggshield.verticals.ai.agents.vibe.os.getenv",
            return_value=str(tmp_path / "vibe-home"),
        ):
            assert (
                Vibe().settings_path("global") == tmp_path / "vibe-home" / "hooks.toml"
            )
            assert Vibe().settings_path("local") == Path(".vibe") / "hooks.toml"
            assert Vibe().settings_format == "toml"

    def test_vibe_settings_template(self):
        hooks = Vibe().settings_template["hooks"]
        assert [hook["type"] for hook in hooks] == ["pre_tool", "post_tool"]
        assert all(hook["match"] == "*" for hook in hooks)

    def test_vibe_post_install_warning_on_untrusted_folder(self, tmp_path: Path):
        """Vibe ignores project hooks in untrusted folders, so a local install
        there must say so instead of reporting plain success."""
        vibe_home = tmp_path / ".vibe"
        vibe_home.mkdir()
        project = tmp_path / "project"
        project.mkdir()

        with patch(
            "ggshield.verticals.ai.agents.vibe.os.getenv",
            return_value=str(vibe_home),
        ), patch("ggshield.verticals.ai.agents.vibe.Path.cwd", return_value=project):
            vibe = Vibe()
            # No trusted_folders.toml at all: the folder is not trusted.
            assert "trusted folders" in (vibe.post_install_warning("local") or "")
            # A global install is unaffected by folder trust.
            assert vibe.post_install_warning("global") is None

            # A TOML literal string: a Windows path's backslashes must not be
            # read as escape sequences.
            (vibe_home / "trusted_folders.toml").write_text(
                f"trusted = ['{project}']\n"
            )
            assert vibe.post_install_warning("local") is None


class TestInstallHooks:
    """Unit tests for the install_hooks function."""

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_cursor_local_fresh(self, mock_home: Any, tmp_path: Path):
        """Install Cursor hooks locally into a fresh directory (no existing config)."""
        mock_home.return_value = tmp_path
        settings_path = tmp_path / ".cursor" / "hooks.json"
        assert not settings_path.exists()

        with patch("ggshield.verticals.ai.installation.Path") as mock_path_cls:
            # Make Path(".") return tmp_path so local mode writes there
            mock_path_cls.side_effect = lambda *a: Path(*a) if a != (".",) else tmp_path
            code = install_hooks("cursor", mode="local")

        assert code == 0
        assert settings_path.exists()
        config = json.loads(settings_path.read_text())
        assert config["version"] == 1
        for key in ("beforeSubmitPrompt", "preToolUse", "postToolUse"):
            assert any("ggshield" in h["command"] for h in config["hooks"][key])

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_claude_global(self, mock_home: Any, tmp_path: Path):
        """Install Claude Code hooks globally."""
        mock_home.return_value = tmp_path
        code = install_hooks("claude-code", mode="global")
        assert code == 0

        settings_path = tmp_path / ".claude" / "settings.json"
        assert settings_path.exists()
        config = json.loads(settings_path.read_text())
        assert "hooks" in config
        for key in ("PreToolUse", "PostToolUse", "UserPromptSubmit"):
            assert key in config["hooks"]

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_claude_global_block_policy_sets_on_failure(
        self, mock_home: Any, tmp_path: Path
    ):
        """Claude Code hooks block if ggshield cannot start when policy is block."""
        mock_home.return_value = tmp_path
        code = install_hooks("claude-code", mode="global", failure_policy="block")
        assert code == 0

        settings_path = tmp_path / ".claude" / "settings.json"
        config = json.loads(settings_path.read_text())
        for key in ("PreToolUse", "PostToolUse", "UserPromptSubmit"):
            for entry in config["hooks"][key]:
                for hook in entry["hooks"]:
                    assert hook["onFailure"] == "block"

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_claude_global_default_policy_omits_on_failure(
        self, mock_home: Any, tmp_path: Path
    ):
        mock_home.return_value = tmp_path
        assert install_hooks("claude-code", mode="global") == 0

        config = json.loads((tmp_path / ".claude" / "settings.json").read_text())
        hooks = [
            hook
            for entries in config["hooks"].values()
            for entry in entries
            for hook in entry["hooks"]
        ]
        assert hooks
        assert all("onFailure" not in hook for hook in hooks)

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_claude_global_block_policy_updates_existing_hook(
        self, mock_home: Any, tmp_path: Path
    ):
        mock_home.return_value = tmp_path
        assert install_hooks("claude-code", mode="global") == 0

        settings_path = tmp_path / ".claude" / "settings.json"
        config = json.loads(settings_path.read_text())
        hooks = [
            hook
            for entries in config["hooks"].values()
            for entry in entries
            for hook in entry["hooks"]
        ]
        assert hooks
        assert all("onFailure" not in hook for hook in hooks)

        assert install_hooks("claude-code", mode="global", failure_policy="block") == 0
        config = json.loads(settings_path.read_text())
        for key in ("PreToolUse", "PostToolUse", "UserPromptSubmit"):
            for entry in config["hooks"][key]:
                for hook in entry["hooks"]:
                    assert hook["onFailure"] == "block"

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_copilot_global(self, mock_home: Any, tmp_path: Path):
        """Install Copilot hooks globally."""
        mock_home.return_value = tmp_path
        code = install_hooks("copilot", mode="global")
        assert code == 0

        settings_path = tmp_path / ".copilot" / "hooks" / "hooks.json"
        assert settings_path.exists()

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_codex_global(self, mock_home: Any, tmp_path: Path):
        """Install Codex hooks globally without touching Codex config.toml."""
        mock_home.return_value = tmp_path
        code = install_hooks("codex", mode="global")
        assert code == 0

        settings_path = tmp_path / ".codex" / "hooks.json"
        assert settings_path.exists()
        config = json.loads(settings_path.read_text())
        for key in ("PreToolUse", "PostToolUse", "UserPromptSubmit"):
            assert key in config["hooks"]

        codex_config = tmp_path / ".codex" / "config.toml"
        assert not codex_config.exists()

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.os.getenv", return_value=None)
    def test_install_vibe_global(
        self,
        mock_getenv: Any,
        mock_vibe_home: Any,
        mock_home: Any,
        tmp_path: Path,
    ):
        mock_home.return_value = tmp_path
        mock_vibe_home.return_value = tmp_path

        code = install_hooks("vibe", mode="global")

        assert code == 0
        settings_path = tmp_path / ".vibe" / "hooks.toml"
        config = tomllib.loads(settings_path.read_text())
        assert [hook["name"] for hook in config["hooks"]] == [
            "ggshield-pre-tool",
            "ggshield-post-tool",
        ]
        assert all("ggshield" in hook["command"] for hook in config["hooks"])
        assert all(hook["strict"] is False for hook in config["hooks"])

        install_hooks("vibe", mode="global")
        config = tomllib.loads(settings_path.read_text())
        assert [hook["name"] for hook in config["hooks"]] == [
            "ggshield-pre-tool",
            "ggshield-post-tool",
        ]

        updated_command = "/opt/ggshield/bin/ggshield secret scan ai-hook"
        with patch(
            "ggshield.verticals.ai.installation.build_hook_command",
            return_value=updated_command,
        ):
            install_hooks("vibe", mode="global", force=True)
        config = tomllib.loads(settings_path.read_text())
        assert all(hook["command"] == updated_command for hook in config["hooks"])

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.os.getenv", return_value=None)
    def test_install_vibe_preserves_existing_toml(
        self,
        mock_getenv: Any,
        mock_vibe_home: Any,
        mock_home: Any,
        tmp_path: Path,
    ):
        mock_home.return_value = tmp_path
        mock_vibe_home.return_value = tmp_path
        settings_path = tmp_path / ".vibe" / "hooks.toml"
        settings_path.parent.mkdir(parents=True)
        settings_path.write_text(
            "# Keep this comment\n"
            "[[hooks]]\n"
            'name = "existing"\n'
            'type = "pre_tool"\n'
            'match = "bash"\n'
            'command = "other-tool"\n'
        )

        install_hooks("vibe", mode="global")

        text = settings_path.read_text()
        config = tomllib.loads(text)
        assert "# Keep this comment" in text
        assert [hook["name"] for hook in config["hooks"]] == [
            "existing",
            "ggshield-pre-tool",
            "ggshield-post-tool",
        ]

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.os.getenv", return_value=None)
    def test_install_vibe_with_corrupt_toml_raises(
        self,
        mock_getenv: Any,
        mock_vibe_home: Any,
        mock_home: Any,
        tmp_path: Path,
    ):
        mock_home.return_value = tmp_path
        mock_vibe_home.return_value = tmp_path
        settings_path = tmp_path / ".vibe" / "hooks.toml"
        settings_path.parent.mkdir(parents=True)
        settings_path.write_text("[[hooks]\n")

        with pytest.raises(UnexpectedError, match="Failed to parse"):
            install_hooks("vibe", mode="global")

        # The file is reported, never repaired: tomlkit alone parses "[[hooks]"
        # as "[[hooks]]" and would write that back over the user's file.
        assert settings_path.read_text() == "[[hooks]\n"

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.os.getenv", return_value=None)
    def test_install_vibe_with_duplicate_inline_key_raises(
        self,
        mock_getenv: Any,
        mock_vibe_home: Any,
        mock_home: Any,
        tmp_path: Path,
    ):
        """A duplicate key in an inline table raises tomlkit's KeyAlreadyPresent,
        which is a TOMLKitError but not a ParseError."""
        mock_home.return_value = tmp_path
        mock_vibe_home.return_value = tmp_path
        settings_path = tmp_path / ".vibe" / "hooks.toml"
        settings_path.parent.mkdir(parents=True)
        settings_path.write_text("a = { x = 1, x = 2 }\n")

        with pytest.raises(UnexpectedError, match="Failed to parse"):
            install_hooks("vibe", mode="global")

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.get_user_home_dir")
    @patch("ggshield.verticals.ai.agents.vibe.os.getenv", return_value=None)
    def test_install_vibe_with_unmergeable_toml_raises(
        self,
        mock_getenv: Any,
        mock_vibe_home: Any,
        mock_home: Any,
        tmp_path: Path,
    ):
        """Valid TOML of the wrong shape reports the same actionable error as a
        syntax error, instead of an unhandled traceback."""
        mock_home.return_value = tmp_path
        mock_vibe_home.return_value = tmp_path
        settings_path = tmp_path / ".vibe" / "hooks.toml"
        settings_path.parent.mkdir(parents=True)
        settings_path.write_text('hooks = "not-a-list"\n')

        with pytest.raises(UnexpectedError, match="Failed to update"):
            install_hooks("vibe", mode="global")

    def test_install_unsupported_agent_raises(self):
        """install_hooks raises ValueError for unsupported agent."""
        with pytest.raises(ValueError, match="Unsupported agent"):
            install_hooks("unknown-agent", mode="local")

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_with_existing_config(self, mock_home: Any, tmp_path: Path):
        """Install hooks when a config file already exists (merges)."""
        mock_home.return_value = tmp_path
        settings_path = tmp_path / ".cursor" / "hooks.json"
        settings_path.parent.mkdir(parents=True)
        settings_path.write_text(json.dumps({"version": 1, "other_key": "keep_me"}))

        with patch("ggshield.verticals.ai.installation.Path") as mock_path_cls:
            mock_path_cls.side_effect = lambda *a: Path(*a) if a != (".",) else tmp_path
            code = install_hooks("cursor", mode="local")

        assert code == 0
        config = json.loads(settings_path.read_text())
        assert config["other_key"] == "keep_me"
        assert "hooks" in config

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_with_corrupt_json_raises(self, mock_home: Any, tmp_path: Path):
        """install_hooks raises UnexpectedError when existing config is invalid JSON."""
        mock_home.return_value = tmp_path
        settings_path = tmp_path / ".cursor" / "hooks.json"
        settings_path.parent.mkdir(parents=True)
        settings_path.write_text("{ invalid json")

        with patch("ggshield.verticals.ai.installation.Path") as mock_path_cls:
            mock_path_cls.side_effect = lambda *a: Path(*a) if a != (".",) else tmp_path
            with pytest.raises(UnexpectedError, match="Failed to parse"):
                install_hooks("cursor", mode="local")

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_already_present(self, mock_home: Any, tmp_path: Path):
        """install_hooks when hooks are already installed reports 'already installed'."""
        mock_home.return_value = tmp_path

        with patch("ggshield.verticals.ai.installation.Path") as mock_path_cls:
            mock_path_cls.side_effect = lambda *a: Path(*a) if a != (".",) else tmp_path
            # Install once
            install_hooks("cursor", mode="local")
            # Install again — should detect already present
            code = install_hooks("cursor", mode="local")

        assert code == 0

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_install_force_updates(self, mock_home: Any, tmp_path: Path):
        """install_hooks with force=True updates existing hooks."""
        mock_home.return_value = tmp_path

        with patch("ggshield.verticals.ai.installation.Path") as mock_path_cls:
            mock_path_cls.side_effect = lambda *a: Path(*a) if a != (".",) else tmp_path
            install_hooks("cursor", mode="local")
            code = install_hooks("cursor", mode="local", force=True)

        assert code == 0


class TestAreHooksInstalledGlobally:
    """Unit tests for the are_hooks_installed_globally function."""

    @patch(
        "ggshield.verticals.ai.installation.hook_executable", return_value="ggshield"
    )
    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_detects_installed_global_hooks(
        self, mock_home: Any, mock_cmd: Any, tmp_path: Path
    ):
        mock_home.return_value = tmp_path

        installed, command = are_hooks_installed_globally("claude-code")
        assert installed is False
        assert command is None

        install_hooks("claude-code", mode="global")

        installed, command = are_hooks_installed_globally("claude-code")
        assert installed is True
        assert command == COMMAND

    @pytest.mark.skipif(os.name == "nt", reason="creates a symlink")
    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_live_command_through_a_launcher_stays_installed(
        self, mock_home: Any, tmp_path: Path
    ):
        """GIVEN a hook pinned to a live binary that install would repoint
        WHEN the status is read
        THEN the agent counts as protected: that hook scans every prompt."""
        mock_home.return_value = tmp_path
        binary = tmp_path / "ggshield-1.53.0" / "ggshield"
        binary.parent.mkdir()
        binary.write_text("")
        launcher = tmp_path / "ggshield"
        launcher.symlink_to(binary)
        versioned = f"{binary} secret scan ai-hook"

        with patch(
            "ggshield.verticals.ai.installation.build_hook_command",
            return_value=versioned,
        ):
            install_hooks("claude-code", mode="global")

        with patch(
            "ggshield.verticals.ai.installation.build_hook_command",
            return_value=f"{launcher} secret scan ai-hook",
        ):
            installed, command = are_hooks_installed_globally("claude-code")

        assert installed is True
        assert command == versioned

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_dead_command_is_reported_with_its_path(
        self, mock_home: Any, tmp_path: Path
    ):
        """GIVEN a hook pinned to a binary an upgrade deleted
        WHEN the status is read
        THEN it is not installed, and the dead command says why."""
        mock_home.return_value = tmp_path
        stale_executable = str(tmp_path / "ggshield-1.53.0" / "ggshield")
        stale = f"{stale_executable} secret scan ai-hook"

        with patch(
            "ggshield.verticals.ai.installation.hook_executable",
            return_value=stale_executable,
        ):
            install_hooks("claude-code", mode="global")

        installed, command = are_hooks_installed_globally("claude-code")

        assert installed is False
        assert command == stale

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_no_settings_file_returns_false(self, mock_home: Any, tmp_path: Path):
        mock_home.return_value = tmp_path
        installed, command = are_hooks_installed_globally("cursor")
        assert installed is False
        assert command is None

    @patch("ggshield.verticals.ai.installation.get_user_home_dir")
    def test_settings_without_ggshield_returns_false(
        self, mock_home: Any, tmp_path: Path
    ):
        mock_home.return_value = tmp_path
        settings = tmp_path / ".cursor" / "hooks.json"
        settings.parent.mkdir(parents=True)
        settings.write_text(
            json.dumps({"hooks": {"preToolUse": [{"command": "other-tool"}]}})
        )
        installed, command = are_hooks_installed_globally("cursor")
        assert installed is False
        assert command is None


HOOK_ARGV = ["secret", "scan", "ai-hook"]
CLAUDE_EVENTS = ("PreToolUse", "PostToolUse", "UserPromptSubmit")


def _claude_config(hook: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "hooks": {
            event: [{"matcher": ".*", "hooks": [dict(hook)]}] for event in CLAUDE_EVENTS
        }
    }


def _claude_hooks(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [config["hooks"][event][0]["hooks"][0] for event in CLAUDE_EVENTS]


def _fill_claude(
    config: Dict[str, Any], command: str, executable: Optional[str]
) -> InstallationStats:
    claude = Claude()
    return _fill_dict(
        config,
        claude.settings_template,
        command,
        overwrite=False,
        stats=InstallationStats(),
        locator=claude.settings_locate,
        executable=executable,
    )


class TestClaudeExecFormOnWindows:
    """Claude Code runs a hook's command string through Git Bash on Windows,
    which drops the backslashes of an unquoted path. There the hook names the
    executable and its arguments separately, so no shell is involved."""

    WIN_PATH = r"C:\Users\user\AppData\Local\Programs\ggshield\ggshield.exe"
    EXEC_FORM = {"type": "command", "command": WIN_PATH, "args": HOOK_ARGV}

    def test_install_writes_the_exec_form(self):
        """GIVEN no Claude Code hook, on Windows
        WHEN the hooks are installed
        THEN each hook holds the executable in `command` and the arguments in `args`."""
        config: Dict[str, Any] = {}
        with patch("ggshield.verticals.ai.installation.os.name", "nt"):
            _fill_claude(config, f"{self.WIN_PATH} secret scan ai-hook", self.WIN_PATH)

        assert _claude_hooks(config) == [self.EXEC_FORM] * 3

    def test_shell_form_hook_is_converted(self):
        """GIVEN a Windows Claude Code hook written as one command string
        WHEN the hooks are installed again from the same ggshield
        THEN it is rewritten in the exec form."""
        command = f"{self.WIN_PATH} secret scan ai-hook"
        config = _claude_config({"type": "command", "command": command})
        with patch("ggshield.verticals.ai.installation.os.name", "nt"):
            _fill_claude(config, command, self.WIN_PATH)

        assert _claude_hooks(config) == [self.EXEC_FORM] * 3

    def test_shell_form_hook_on_another_live_ggshield_keeps_its_binary(
        self, tmp_path: Path
    ):
        """GIVEN a Windows Claude Code hook written as one command string, on another live ggshield
        WHEN the hooks are installed again
        THEN it is rewritten in the exec form, still running that other ggshield."""
        other = str(tmp_path / "ggshield.exe")
        Path(other).write_text("")
        config = _claude_config(
            {"type": "command", "command": f"{other} secret scan ai-hook"}
        )
        with patch("ggshield.verticals.ai.installation.os.name", "nt"):
            stats = _fill_claude(
                config, f"{self.WIN_PATH} secret scan ai-hook", self.WIN_PATH
            )

        expected = {"type": "command", "command": other, "args": HOOK_ARGV}
        assert _claude_hooks(config) == [expected] * 3
        assert stats.configured == list(CLAUDE_EVENTS)

    @pytest.mark.parametrize(
        "script", [Path("ggshield-tools") / "run.cmd", Path("ggshield.cmd")]
    )
    def test_shell_form_hook_on_a_script_is_left_alone(
        self, tmp_path: Path, script: Path
    ):
        """GIVEN a Windows Claude Code hook running a live script, not a ggshield executable
        WHEN the hooks are installed again
        THEN it is kept as one command string: the exec form cannot run a script."""
        path = tmp_path / script
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("")
        hook = {"type": "command", "command": f"{path} secret scan ai-hook"}
        config = _claude_config(hook)
        with patch("ggshield.verticals.ai.installation.os.name", "nt"):
            _fill_claude(config, f"{self.WIN_PATH} secret scan ai-hook", self.WIN_PATH)

        assert _claude_hooks(config) == [hook] * 3

    def test_exec_form_hook_is_reported_as_a_command_line(self, tmp_path: Path):
        """GIVEN a Windows Claude Code hook in the exec form, on a live binary
        WHEN the hooks are installed again
        THEN it is kept, counts as configured, and is reported as the command line it runs.
        """
        executable = str(tmp_path / "ggshield.exe")
        Path(executable).write_text("")
        command = f"{executable} secret scan ai-hook"
        hook = {"type": "command", "command": executable, "args": HOOK_ARGV}
        config = _claude_config(hook)
        with patch("ggshield.verticals.ai.installation.os.name", "nt"):
            stats = _fill_claude(config, command, executable)

        assert _claude_hooks(config) == [hook] * 3
        assert (stats.command, stats.configured) == (command, list(CLAUDE_EVENTS))

    def test_dead_exec_form_hook_outside_windows_gets_the_shell_form(
        self, tmp_path: Path
    ):
        """GIVEN a Claude Code hook in the exec form whose binary is gone, outside Windows
        WHEN the hooks are installed again
        THEN it is repointed as one command string, without the old `args`."""
        config = _claude_config(
            {
                "type": "command",
                "command": str(tmp_path / "gone" / "ggshield"),
                "args": HOOK_ARGV,
            }
        )
        with patch("ggshield.verticals.ai.installation.os.name", "posix"):
            _fill_claude(config, COMMAND, None)

        assert _claude_hooks(config) == [{"type": "command", "command": COMMAND}] * 3


@contextlib.contextmanager
def _simulate_platform(argv=("ggshield", "install"), *, windows, frozen=None):
    """Run build_hook_command as if on a given OS, regardless of the test host.

    Patches the path primitives the function uses (``os.name`` and the
    ``os.path`` functions) to the chosen flavor (ntpath or posixpath) so the
    same assertions hold whether the runner is Linux or Windows. ``frozen``
    names the ``sys.executable`` of a PyInstaller bundle; without it the
    argv[0] code paths are exercised.
    """
    flavor = ntpath if windows else posixpath
    mod = "ggshield.verticals.ai.installation"
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch(f"{mod}.sys.argv", list(argv)))
        stack.enter_context(patch(f"{mod}.os.name", "nt" if windows else "posix"))
        stack.enter_context(patch(f"{mod}.os.path.abspath", flavor.abspath))
        stack.enter_context(patch(f"{mod}.os.path.dirname", flavor.dirname))
        stack.enter_context(patch(f"{mod}.os.path.join", flavor.join))
        stack.enter_context(patch(f"{mod}.os.path.normpath", flavor.normpath))
        stack.enter_context(
            patch.object(sys, "frozen", frozen is not None, create=True)
        )
        if frozen is not None:
            stack.enter_context(patch.object(sys, "executable", frozen, create=True))
        yield


class TestBuildHookCommand:
    """Unit tests for build_hook_command (cross-platform).

    The hook is pinned to the absolute path of the ggshield that ran install,
    so it does not depend on the hook process's PATH (which differs from the
    user's shell and across launch contexts).
    """

    def test_absolute_argv0_is_used_verbatim(self):
        """An absolute argv[0] is used as-is (symlinks NOT resolved, so the
        stable launcher path survives version upgrades)."""
        with _simulate_platform(
            ["/opt/homebrew/bin/ggshield", "install"], windows=False
        ):
            assert (
                build_hook_command() == "/opt/homebrew/bin/ggshield secret scan ai-hook"
            )

    def test_windows_path_with_spaces_is_quoted(self):
        """On Windows, a path containing spaces is double-quoted so the shell
        does not split it (e.g. a username with a space)."""
        win_path = r"C:\Users\John Doe\AppData\Local\Programs\ggshield\ggshield.exe"
        with _simulate_platform([win_path, "install"], windows=True):
            assert build_hook_command() == f'"{win_path}" secret scan ai-hook'

    def test_windows_path_without_spaces_not_quoted(self):
        """On Windows, a space-free path is left unquoted (some agent parsers
        do not expect quoting)."""
        win_path = r"C:\Python312\Scripts\ggshield.exe"
        with _simulate_platform([win_path, "install"], windows=True):
            assert build_hook_command() == f"{win_path} secret scan ai-hook"

    def test_posix_path_with_spaces_is_shell_quoted(self):
        """On POSIX, shlex.quote protects a path containing spaces."""
        with _simulate_platform(
            ["/home/jane doe/.local/bin/ggshield", "install"], windows=False
        ):
            assert (
                build_hook_command()
                == "'/home/jane doe/.local/bin/ggshield' secret scan ai-hook"
            )

    def test_path_argv0_is_made_absolute(self):
        """An argv[0] that carries a path separator (explicit path, relative
        `./ggshield`, or a `uv run` venv path) is absolutized as-is."""
        for argv0 in (
            "/opt/homebrew/bin/ggshield",  # explicit absolute path
            "/proj/.venv/bin/ggshield",  # `uv run ggshield`
        ):
            with _simulate_platform([argv0, "install"], windows=False):
                assert build_hook_command() == f"{argv0} secret scan ai-hook"

    def test_bare_name_is_resolved_via_path(self):
        """A bare `ggshield` (the normal pip/pipx/Homebrew shell case) is NOT
        rewritten to an absolute path by the shell, so abspath would pin it to
        the CWD (NHI-1842). It must be resolved against the install-time PATH."""
        with _simulate_platform(["ggshield", "install"], windows=False), patch(
            "ggshield.verticals.ai.installation.shutil.which",
            return_value="/opt/homebrew/bin/ggshield",
        ) as which:
            assert (
                build_hook_command() == "/opt/homebrew/bin/ggshield secret scan ai-hook"
            )
        which.assert_called_once_with("ggshield")

    def test_bare_name_not_on_path_falls_back_to_abspath(self):
        """If PATH lookup fails (bare name no longer on PATH), fall back to
        abspath rather than to sys.executable, which is the Python interpreter,
        not ggshield."""
        with _simulate_platform(["ggshield", "install"], windows=False), patch(
            "ggshield.verticals.ai.installation.shutil.which", return_value=None
        ), patch(
            "ggshield.verticals.ai.installation.os.path.abspath",
            return_value="/tmp/ggshield",
        ):
            assert build_hook_command() == "/tmp/ggshield secret scan ai-hook"

    @pytest.mark.skipif(
        os.name == "nt",
        reason="asserts POSIX executable-bit / no-.exe-suffix semantics",
    )
    def test_wheel_install_prefers_the_dispatcher_sibling(self, tmp_path):
        """In a platform-wheel install the user runs `ggshield` (the Rust
        dispatcher), which execs its `ggshield-py` sibling -- so argv[0] names
        ggshield-py by the time Python builds the hook command. Pin the hook to
        the dispatcher, or every hook call pays the Python startup the wheel
        shipped a native binary to avoid."""
        launcher = tmp_path / "ggshield-py"
        launcher.write_text("")
        dispatcher = tmp_path / "ggshield"
        dispatcher.write_text("")
        dispatcher.chmod(0o755)
        with _simulate_platform([str(launcher), "machine", "setup"], windows=False):
            assert build_hook_command() == f"{dispatcher} secret scan ai-hook"

    def test_pure_wheel_install_keeps_its_own_path(self):
        """The pure-Python wheel installs no dispatcher: `ggshield` IS the Python
        entry point, and the sibling lookup must not turn it into a self-exec."""
        with _simulate_platform(
            ["/proj/.venv/bin/ggshield", "machine", "setup"], windows=False
        ):
            assert (
                build_hook_command() == "/proj/.venv/bin/ggshield secret scan ai-hook"
            )

    def test_frozen_bundle_uses_sys_executable(self):
        """In a PyInstaller standalone bundle (.pkg/.deb/.rpm) the frozen binary
        IS ggshield, so sys.executable is the correct self-path -- and PATH must
        NOT be consulted, to avoid resolving a different ggshield install."""
        with patch.object(sys, "frozen", True, create=True), patch.object(
            sys, "executable", "/opt/ggshield/ggshield", create=True
        ), patch("ggshield.verticals.ai.installation.shutil.which") as which:
            assert build_hook_command() == "/opt/ggshield/ggshield secret scan ai-hook"
        which.assert_not_called()

    # These two assert POSIX file semantics that build_hook_command does not
    # use on Windows: the sibling is named `ggshield` (no `.exe` suffix) and
    # its executability is the POSIX x-bit (os.access(X_OK)), which Windows
    # ignores. The Windows dispatcher-preference (the `.exe` branch in
    # build_hook_command) still runs in production and is exercised by the real
    # PyInstaller Windows packaging job; it just has no dedicated Windows unit
    # test here. Honest scoping, not a silent skip.
    @pytest.mark.skipif(
        os.name == "nt",
        reason="asserts POSIX executable-bit / no-.exe-suffix semantics",
    )
    def test_frozen_bundle_prefers_the_dispatcher_sibling(self, tmp_path):
        """In a dispatcher bundle, PyInstaller's sys.executable names the
        internal ggshield-py launcher (it comes from /proc/self/exe, not
        argv[0]). The hook must point at the sibling `ggshield` dispatcher,
        which answers `secret scan ai-hook` natively -- otherwise every hook
        call pays the Python startup the dispatcher exists to remove."""
        launcher = tmp_path / "ggshield-py"
        launcher.write_text("")
        dispatcher = tmp_path / "ggshield"
        dispatcher.write_text("")
        dispatcher.chmod(0o755)
        with patch.object(sys, "frozen", True, create=True), patch.object(
            sys, "executable", str(launcher), create=True
        ):
            assert build_hook_command() == f"{dispatcher} secret scan ai-hook"

    def test_frozen_bundle_without_dispatcher_keeps_sys_executable(self, tmp_path):
        """An older bundle has no dispatcher next to the launcher: keep
        sys.executable, exactly as before."""
        launcher = tmp_path / "ggshield-py"
        launcher.write_text("")
        with patch.object(sys, "frozen", True, create=True), patch.object(
            sys, "executable", str(launcher), create=True
        ):
            assert build_hook_command() == f"{launcher} secret scan ai-hook"

    @pytest.mark.skipif(
        os.name == "nt",
        reason="asserts POSIX executable-bit / no-.exe-suffix semantics",
    )
    def test_frozen_bundle_ignores_a_non_executable_dispatcher(self, tmp_path):
        """A `ggshield` file that cannot be executed (broken install) must not
        be written into the hook command -- the agent would see a failing hook
        on every tool call."""
        launcher = tmp_path / "ggshield-py"
        launcher.write_text("")
        dispatcher = tmp_path / "ggshield"
        dispatcher.write_text("")
        dispatcher.chmod(0o644)
        with patch.object(sys, "frozen", True, create=True), patch.object(
            sys, "executable", str(launcher), create=True
        ):
            assert build_hook_command() == f"{launcher} secret scan ai-hook"

    def test_frozen_bundle_prefers_the_stable_launcher(self):
        """GIVEN a frozen macOS bundle installed in a versioned directory
        WHEN /usr/local/bin/ggshield resolves to that very binary
        THEN the hook is pinned to the launcher, which survives an upgrade."""
        versioned = "/opt/gitguardian/ggshield-1.53.0/ggshield"
        with _simulate_platform(windows=False, frozen=versioned), patch(
            "ggshield.verticals.ai.installation.os.path.realpath",
            lambda path: versioned if path == "/usr/local/bin/ggshield" else path,
        ):
            assert build_hook_command() == "/usr/local/bin/ggshield secret scan ai-hook"

    def test_frozen_dispatcher_bundle_prefers_the_stable_launcher(self):
        """GIVEN a frozen bundle whose hook binary is the sibling dispatcher
        WHEN /usr/local/bin/ggshield resolves to that dispatcher
        THEN the launcher wins: the sibling is picked first, so the launcher has
        the dispatcher to match against and no versioned path is written."""
        versioned = "/opt/gitguardian/ggshield-1.53.0/ggshield"
        with _simulate_platform(windows=False, frozen=f"{versioned}-py"), patch(
            "ggshield.verticals.ai.installation.os.access", return_value=True
        ), patch(
            "ggshield.verticals.ai.installation.os.path.realpath",
            lambda path: versioned if path == "/usr/local/bin/ggshield" else path,
        ):
            assert build_hook_command() == "/usr/local/bin/ggshield secret scan ai-hook"

    def test_frozen_bundle_ignores_a_launcher_to_another_binary(self):
        """GIVEN a frozen bundle on a machine that also has a Homebrew ggshield
        WHEN /usr/local/bin/ggshield resolves to that other install
        THEN the bundle path is kept: the other binary holds no credentials."""
        versioned = "/opt/gitguardian/ggshield-1.53.0/ggshield"
        with _simulate_platform(windows=False, frozen=versioned), patch(
            "ggshield.verticals.ai.installation.os.path.realpath",
            lambda path: (
                "/opt/homebrew/bin/ggshield"
                if path == "/usr/local/bin/ggshield"
                else path
            ),
        ):
            assert build_hook_command() == f"{versioned} secret scan ai-hook"

    def test_stable_launcher_is_not_used_outside_a_frozen_bundle(self):
        """GIVEN a pip/Homebrew install (not frozen)
        WHEN a launcher would resolve to the same file
        THEN argv[0] is still used verbatim, symlinks unresolved."""
        with _simulate_platform(
            ["/opt/homebrew/bin/ggshield", "install"], windows=False
        ), patch(
            "ggshield.verticals.ai.installation.os.path.realpath",
            lambda path: "/opt/homebrew/bin/ggshield",
        ):
            assert (
                build_hook_command() == "/opt/homebrew/bin/ggshield secret scan ai-hook"
            )

    def test_frozen_bundle_on_windows_ignores_posix_launchers(self):
        """GIVEN a frozen Windows install
        WHEN the POSIX launcher paths would match
        THEN they are ignored: they mean nothing on Windows."""
        exe = r"C:\Program Files\GitGuardian\ggshield\ggshield.exe"
        with _simulate_platform(windows=True, frozen=exe), patch(
            "ggshield.verticals.ai.installation.os.path.realpath", lambda path: exe
        ):
            assert build_hook_command() == f'"{exe}" secret scan ai-hook'


_KIRO_TRIGGERS = ["UserPromptSubmit", "PreToolUse", "PostToolUse"]


@pytest.fixture
def home() -> Path:
    home = Path(os.environ["GG_USER_HOME_DIR"])
    home.mkdir(parents=True, exist_ok=True)
    return home


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    return project


@patch("ggshield.verticals.ai.installation.build_hook_command", return_value=COMMAND)
class TestAiHookPosture:
    @staticmethod
    def _status(name: str) -> AgentHookStatus:
        return next(status for status in ai_hook_posture() if status.name == name)

    @pytest.mark.parametrize(
        "agent, events",
        [
            ("claude-code", ["PreToolUse", "PostToolUse", "UserPromptSubmit"]),
            ("codex", ["PreToolUse", "PostToolUse", "UserPromptSubmit"]),
            ("copilot", ["PreToolUse", "PostToolUse", "UserPromptSubmit"]),
            ("cursor", ["beforeSubmitPrompt", "preToolUse", "postToolUse"]),
            ("junie", ["UserPromptSubmit", "PreToolUse"]),
            ("kiro", _KIRO_TRIGGERS),
            ("vibe", ["pre_tool", "post_tool"]),
            ("vscode", ["PreToolUse", "PostToolUse", "UserPromptSubmit"]),
        ],
    )
    def test_names_each_expected_event(self, _cmd: Any, home: Path, agent, events):
        status = hook_file_status(agent, "global")
        assert (status.state, status.missing) == ("not configured", events)

        install_hooks(agent, mode="global")
        assert hook_file_status(agent, "global").state == "configured"

    def test_only_present_agents_are_reported(self, _cmd: Any, home: Path, project):
        assert ai_hook_posture() == []
        install_hooks("cursor", mode="global")
        assert [status.name for status in ai_hook_posture()] == ["cursor"]

    def test_missing_event_is_partial(self, _cmd: Any, home: Path, project: Path):
        install_hooks("cursor", mode="global")
        settings = home / ".cursor" / "hooks.json"
        config = json.loads(settings.read_text())
        del config["hooks"]["beforeSubmitPrompt"]
        settings.write_text(json.dumps(config))

        status = self._status("cursor")

        assert (status.user.state, status.user.missing) == (
            "partial",
            ["beforeSubmitPrompt"],
        )
        assert not status.ok

    def test_foreign_commands_in_kiro_slots_are_not_configured(
        self, _cmd: Any, home: Path, project: Path, capsys: pytest.CaptureFixture
    ):
        """GIVEN Kiro's three hook slots, each holding another tool's command
        WHEN the status is read, then setup runs
        THEN it is not configured, and setup leaves those commands in place."""
        settings = home / ".kiro" / "hooks" / "ggshield.json"
        settings.parent.mkdir(parents=True)
        foreign = {
            "version": "v1",
            "hooks": [
                {"trigger": trigger, "action": {"type": "command", "command": "lint"}}
                for trigger in _KIRO_TRIGGERS
            ],
        }
        settings.write_text(json.dumps(foreign))

        status = self._status("kiro")
        assert (status.user.state, status.user.foreign) == (
            "not configured",
            _KIRO_TRIGGERS,
        )

        assert install_hooks("kiro", mode="global") == 0
        hooks = json.loads(settings.read_text())["hooks"]
        assert [hook["action"]["command"] for hook in hooks] == ["lint"] * 3
        assert "Another command holds the Kiro hook slot" in capsys.readouterr().err

    def test_force_replaces_a_foreign_command(
        self, _cmd: Any, home: Path, project: Path, capsys: pytest.CaptureFixture
    ):
        settings = home / ".kiro" / "hooks" / "ggshield.json"
        settings.parent.mkdir(parents=True)
        settings.write_text(
            json.dumps(
                {"hooks": [{"trigger": "PreToolUse", "action": {"command": "lint"}}]}
            )
        )

        assert install_hooks("kiro", mode="global", force=True) == 0
        assert "Another command" not in capsys.readouterr().err
        assert self._status("kiro").user.state == "configured"

    def test_foreign_and_missing_events_are_both_named(
        self, _cmd: Any, home: Path, project: Path
    ):
        settings = home / ".kiro" / "hooks" / "ggshield.json"
        settings.parent.mkdir(parents=True)
        settings.write_text(
            json.dumps(
                {"hooks": [{"trigger": "PreToolUse", "action": {"command": "lint"}}]}
            )
        )

        (line,) = format_hook_status(self._status("kiro"))

        assert "UserPromptSubmit, PostToolUse missing" in click.unstyle(line)
        assert "another command holds the hook slot (PreToolUse)" in line

    @pytest.mark.parametrize(
        "content",
        [
            '{"hooks": []}',
            "[]",
            '{"hooks": {"PreToolUse": [{"matcher": ".*", "hooks": [{"command": 5}]}]}}',
        ],
    )
    def test_unexpected_shape_in_the_project_is_unreadable(
        self, _cmd: Any, home: Path, project: Path, content: str
    ):
        """A cloned repository's settings must not crash doctor."""
        install_hooks("claude-code", mode="global")
        (project / ".claude").mkdir()
        (project / ".claude" / "settings.json").write_text(content)

        status = self._status("claude-code")

        assert status.project is not None
        assert status.project.state == "unreadable"

    def test_unparsable_settings_are_unreadable(
        self, _cmd: Any, home: Path, project: Path
    ):
        settings = home / ".cursor" / "hooks.json"
        settings.parent.mkdir(parents=True)
        settings.write_text("{")

        status = self._status("cursor")

        assert status.user.state == "unreadable"
        assert str(settings) in status.user.error

    def test_project_only_install_is_reported(
        self, _cmd: Any, home: Path, project: Path
    ):
        (home / ".claude").mkdir()
        install_hooks("claude-code", mode="local")

        status = self._status("claude-code")

        assert status.user.state == "not configured"
        assert status.project is not None
        assert status.project.state == "configured"

    def test_project_settings_without_our_hook_are_not_reported(
        self, _cmd: Any, home: Path, project: Path
    ):
        install_hooks("claude-code", mode="global")
        (project / ".claude").mkdir()
        (project / ".claude" / "settings.json").write_text('{"model": "opus"}')

        assert self._status("claude-code").project is None

    def test_project_disabling_hooks_is_reported(
        self, _cmd: Any, home: Path, project: Path
    ):
        install_hooks("claude-code", mode="global")
        (project / ".claude").mkdir()
        (project / ".claude" / "settings.json").write_text('{"disableAllHooks": true}')

        status = self._status("claude-code")

        assert status.user.state == "configured"
        assert status.disabled_reason == (
            f"{Path('.claude') / 'settings.json'} sets disableAllHooks"
        )
        assert not status.ok

    def test_local_settings_take_precedence_over_the_project(
        self, _cmd: Any, home: Path, project: Path
    ):
        install_hooks("claude-code", mode="global")
        (project / ".claude").mkdir()
        (project / ".claude" / "settings.json").write_text('{"disableAllHooks": true}')
        (project / ".claude" / "settings.local.json").write_text(
            '{"disableAllHooks": false}'
        )

        assert self._status("claude-code").ok

    def test_project_check_can_be_skipped(self, _cmd: Any, home: Path, project: Path):
        (home / ".claude").mkdir()
        install_hooks("claude-code", mode="local")
        (project / ".claude" / "settings.json").write_text('{"disableAllHooks": true}')

        (status,) = ai_hook_posture(project=False)

        assert (status.project, status.disabled_reason) == (None, None)

    def test_user_disabling_hooks_is_reported_without_a_project(
        self, _cmd: Any, home: Path, project: Path
    ):
        install_hooks("claude-code", mode="global")
        settings = home / ".claude" / "settings.json"
        config = json.loads(settings.read_text())
        settings.write_text(json.dumps({**config, "disableAllHooks": True}))

        (without_project,) = ai_hook_posture(project=False)
        for status in (self._status("claude-code"), without_project):
            assert status.disabled_reason == f"{settings} sets disableAllHooks"
            assert not status.ok

    @staticmethod
    def _approve_codex_hooks(home: Path, extra: str = "") -> None:
        hooks = home / ".codex" / "hooks.json"
        entries = "".join(
            f"[hooks.state.'{hooks}:{event}:0:0']\n"
            f'trusted_hash = "sha256:00"\n{extra}\n'
            for event in ("pre_tool_use", "post_tool_use", "user_prompt_submit")
        )
        (home / ".codex" / "config.toml").write_text(entries)

    def test_codex_hook_without_approval_gets_a_hint(
        self, _cmd: Any, home: Path, project: Path
    ):
        install_hooks("codex", mode="global")

        status = self._status("codex")

        assert status.hint == (
            "Codex may need you to approve the hook: open Codex and type /hooks"
        )
        assert status.ok
        assert any("/hooks" in line for line in format_hook_status(status))

    def test_approved_codex_hook_gets_no_hint(
        self, _cmd: Any, home: Path, project: Path
    ):
        install_hooks("codex", mode="global")
        self._approve_codex_hooks(home)

        assert self._status("codex").hint is None

    def test_disabled_codex_hook_gets_a_hint(
        self, _cmd: Any, home: Path, project: Path
    ):
        install_hooks("codex", mode="global")
        self._approve_codex_hooks(home, extra="enabled = false")

        assert "/hooks" in (self._status("codex").hint or "")

    @pytest.mark.parametrize(
        "features, key",
        [
            ("hooks = false", "hooks"),
            # Codex's legacy alias, used only when `hooks` is absent.
            ("codex_hooks = false", "codex_hooks"),
            ("hooks = false\ncodex_hooks = true", "hooks"),
        ],
    )
    def test_codex_hooks_feature_off_gets_a_hint(
        self, _cmd: Any, home: Path, project: Path, features: str, key: str
    ):
        install_hooks("codex", mode="global")
        self._approve_codex_hooks(home)
        config = home / ".codex" / "config.toml"
        config.write_text(f"[features]\n{features}\n\n" + config.read_text())

        assert self._status("codex").hint == (
            f"Codex may not run hooks: {config} sets [features] {key} = false"
        )

    def test_codex_hooks_feature_on_wins_over_legacy_alias(
        self, _cmd: Any, home: Path, project: Path
    ):
        install_hooks("codex", mode="global")
        self._approve_codex_hooks(home)
        config = home / ".codex" / "config.toml"
        config.write_text(
            "[features]\nhooks = true\ncodex_hooks = false\n\n" + config.read_text()
        )

        assert self._status("codex").hint is None

    def test_unconfigured_codex_gets_no_approval_hint(
        self, _cmd: Any, home: Path, project: Path
    ):
        (home / ".codex").mkdir()

        assert self._status("codex").hint is None

    def test_odd_codex_hooks_file_gets_no_crash(
        self, _cmd: Any, home: Path, project: Path
    ):
        install_hooks("codex", mode="global")
        hooks = home / ".codex" / "hooks.json"
        config = json.loads(hooks.read_text())
        config["hooks"]["Stop"] = 3
        config["hooks"]["SessionStart"] = [{"hooks": 3}, "x"]
        hooks.write_text(json.dumps(config))
        self._approve_codex_hooks(home)

        assert self._status("codex").hint is None


_CODEX_EVENTS = ["PreToolUse", "PostToolUse", "UserPromptSubmit"]


@patch("ggshield.verticals.ai.installation.build_hook_command", return_value=COMMAND)
@patch("ggshield.verticals.ai.agents.codex.codex_version", return_value=None)
class TestCodexManagedHooks:
    """The ggshield hook in Codex's requirements.toml, which root setup writes."""

    @staticmethod
    def _ggshield_commands(requirements: Dict[str, Any]) -> List[str]:
        return [
            handler["command"]
            for event in _CODEX_EVENTS
            for group in requirements["hooks"][event]
            for handler in group["hooks"]
        ]

    def test_creates_the_file(self, _version, _cmd, codex_requirements_path: Path):
        assert install_managed_hooks("codex")

        requirements = tomllib.loads(codex_requirements_path.read_text())
        assert requirements["features"] == {"hooks": True}
        assert self._ggshield_commands(requirements) == [COMMAND] * 3
        mode = codex_requirements_path.stat().st_mode & 0o777
        # Windows has no POSIX modes; elsewhere every user must read the policy.
        assert os.name == "nt" or mode == 0o644

    @pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
    def test_new_folder_is_readable_under_a_strict_umask(
        self, _version, _cmd, codex_requirements_path: Path
    ):
        old = os.umask(0o077)
        try:
            assert install_managed_hooks("codex")
        finally:
            os.umask(old)

        assert codex_requirements_path.parent.stat().st_mode & 0o777 == 0o755

    @pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
    def test_existing_folder_users_cannot_read_is_opened(
        self, _version, _cmd, codex_requirements_path: Path
    ):
        codex_requirements_path.parent.mkdir(mode=0o750)
        codex_requirements_path.parent.chmod(0o750)

        assert install_managed_hooks("codex")

        assert codex_requirements_path.parent.stat().st_mode & 0o777 == 0o755

    def test_keeps_unrelated_keys_and_hooks(
        self, _version, _cmd, codex_requirements_path: Path
    ):
        codex_requirements_path.parent.mkdir()
        codex_requirements_path.write_text(
            "# set by IT\n"
            'allowed_approval_policies = ["on-request"]\n'
            "\n"
            "[[hooks.PreToolUse]]\n"
            'matcher = "^Bash$"\n'
            "[[hooks.PreToolUse.hooks]]\n"
            'type = "command"\n'
            'command = "/opt/it/audit.sh"\n'
        )

        assert install_managed_hooks("codex")

        text = codex_requirements_path.read_text()
        assert text.startswith("# set by IT\n")
        requirements = tomllib.loads(text)
        assert requirements["allowed_approval_policies"] == ["on-request"]
        assert requirements["hooks"]["PreToolUse"][0] == {
            "matcher": "^Bash$",
            "hooks": [{"type": "command", "command": "/opt/it/audit.sh"}],
        }
        assert COMMAND in str(requirements["hooks"]["PreToolUse"][1:])

    def test_is_idempotent(self, _version, _cmd, codex_requirements_path: Path):
        assert install_managed_hooks("codex")
        first = codex_requirements_path.read_text()

        assert install_managed_hooks("codex")

        assert codex_requirements_path.read_text() == first
        requirements = tomllib.loads(first)
        assert self._ggshield_commands(requirements) == [COMMAND] * 3

    def test_pins_hooks_in_an_existing_features_table(
        self, _version, _cmd, codex_requirements_path: Path
    ):
        codex_requirements_path.parent.mkdir()
        codex_requirements_path.write_text(
            "[features]\nhooks = false\nunified_exec = false\n"
        )

        assert install_managed_hooks("codex")

        requirements = tomllib.loads(codex_requirements_path.read_text())
        assert requirements["features"] == {"hooks": True, "unified_exec": False}

    def test_malformed_file_is_left_alone(
        self, _version, _cmd, codex_requirements_path: Path, capsys
    ):
        codex_requirements_path.parent.mkdir()
        codex_requirements_path.write_text("[[hooks]\n")

        assert not install_managed_hooks("codex")

        assert codex_requirements_path.read_text() == "[[hooks]\n"
        assert "could not write the managed Codex hook" in capsys.readouterr().err

    def test_warns_when_codex_ignores_managed_hooks(
        self, version, _cmd, codex_requirements_path: Path, capsys
    ):
        version.return_value = Version("0.123.0")

        assert install_managed_hooks("codex")

        assert "Codex 0.123.0 ignores the hooks in" in capsys.readouterr().err

    def test_stands_for_the_user_file(
        self, _version, _cmd, home: Path, codex_requirements_path: Path
    ):
        """GIVEN the managed hook WHEN a user's status is read THEN it is configured
        from requirements.toml, with no /hooks approval to wait for."""
        (home / ".codex").mkdir()
        install_managed_hooks("codex")

        (status,) = ai_hook_posture(project=False)

        assert (status.user.state, status.user.path) == (
            "configured",
            str(codex_requirements_path),
        )
        assert status.hint is None
        assert are_hooks_installed_globally("codex") == (True, COMMAND)
        assert "managed machine-wide in" in format_hook_status(status)[0]

    def test_hint_names_a_codex_too_old_for_managed_hooks(
        self, version, _cmd, home: Path
    ):
        (home / ".codex").mkdir()
        install_managed_hooks("codex")
        version.return_value = Version("0.120.0")

        (status,) = ai_hook_posture(project=False)

        assert status.hint is not None and "upgrade Codex to 0.124.0" in status.hint

    def test_dead_managed_hook_leaves_the_user_hook_and_its_hint(
        self, _version, _cmd, home: Path, codex_requirements_path: Path
    ):
        """GIVEN a managed hook whose ggshield binary an upgrade removed, and a user
            hook Codex has not approved
        WHEN the status is read
        THEN the user file is reported, with the /hooks approval hint."""
        install_hooks("codex", mode="global")
        codex_requirements_path.parent.mkdir()
        codex_requirements_path.write_text(
            "[[hooks.PreToolUse]]\n"
            'matcher = ".*"\n'
            "[[hooks.PreToolUse.hooks]]\n"
            'type = "command"\n'
            'command = "/gone/ggshield secret scan ai-hook"\n'
        )

        (status,) = ai_hook_posture(project=False)

        assert status.user.path == str(home / ".codex" / "hooks.json")
        assert status.hint is not None and "/hooks" in status.hint

    def test_user_install_removes_the_user_copy(
        self, _version, _cmd, home: Path, codex_requirements_path: Path
    ):
        """GIVEN a user hooks.json from an earlier per-user setup, next to another
            tool's hook in the same group
        WHEN the managed hook exists and the user's hook is installed
        THEN only the ggshield handlers leave hooks.json: Codex would run both."""
        install_hooks("codex", mode="global")
        hooks_path = home / ".codex" / "hooks.json"
        config = json.loads(hooks_path.read_text())
        audit = {"type": "command", "command": "/opt/it/audit.sh"}
        config["hooks"]["PreToolUse"][0]["hooks"].append(audit)
        config["hooks"]["Stop"] = [{"hooks": [audit]}]
        hooks_path.write_text(json.dumps(config))
        install_managed_hooks("codex")

        assert install_hooks("codex", mode="global") == 0

        assert json.loads(hooks_path.read_text())["hooks"] == {
            "PreToolUse": [{"matcher": ".*", "hooks": [audit]}],
            "Stop": [{"hooks": [audit]}],
        }
        assert hook_file_status("codex", "global").path == str(codex_requirements_path)

    def test_user_install_keeps_the_copy_for_a_codex_too_old(
        self, version, _cmd, home: Path
    ):
        install_hooks("codex", mode="global")
        install_managed_hooks("codex")
        version.return_value = Version("0.120.0")

        assert install_hooks("codex", mode="global") == 0

        assert COMMAND in (home / ".codex" / "hooks.json").read_text()

    def test_unwritable_user_file_only_warns(
        self, _version, _cmd, home: Path, monkeypatch, capsys
    ):
        install_hooks("codex", mode="global")
        install_managed_hooks("codex")
        write_text = Path.write_text

        def fail_on_hooks_json(path: Path, *args: Any, **kwargs: Any) -> int:
            if path.name == "hooks.json":
                raise PermissionError("read-only")
            return write_text(path, *args, **kwargs)

        monkeypatch.setattr(Path, "write_text", fail_on_hooks_json)

        assert install_hooks("codex", mode="global") == 0

        assert "Codex may run it twice: read-only" in capsys.readouterr().err

    def test_features_that_is_not_a_table_fails_cleanly(
        self, _version, _cmd, codex_requirements_path: Path, capsys
    ):
        codex_requirements_path.parent.mkdir()
        codex_requirements_path.write_text('features = "x"\n')

        assert not install_managed_hooks("codex")

        assert codex_requirements_path.read_text() == 'features = "x"\n'
        assert "could not write the managed Codex hook" in capsys.readouterr().err

    def test_user_install_without_a_managed_hook_is_unchanged(
        self, _version, _cmd, home: Path, codex_requirements_path: Path
    ):
        assert install_hooks("codex", mode="global") == 0

        assert COMMAND in (home / ".codex" / "hooks.json").read_text()
        assert not codex_requirements_path.exists()
