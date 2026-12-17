import json
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Literal, Optional

import click
import jwt
from packaging.version import InvalidVersion, Version
from pygitguardian.models import AIDiscovery, MCPActivityRequest

from ggshield.core.dirs import get_user_home_dir

from ..agent_activity.sources import JSONLActivitySource, SQLiteActivitySource
from ..models import Agent, EventType, HookPayload, HookResult, MCPConfiguration, Scope
from .claude_code import _mangle_server_name


class ThreadActivitySource(SQLiteActivitySource):
    """The title and name of every Codex thread.

    The rollout JSONL carries no title: Codex stores the LLM-generated title
    and the user-set name of a thread in the threads table of
    ~/.codex/state_<N>.sqlite, keyed by the same id as the rollout session. Only
    these four columns are shipped; the rest of the row (first user message,
    preview, cwd, …) is already in the rollout or is of no use to the server.
    """

    kind = "4_thread_metadata"
    # SELECT * because naming the columns fails on a database that predates one
    # of them (`name` arrives in Codex's migration 0041), losing every title.
    query = "SELECT * FROM threads"
    key_columns = ("id",)
    columns = ("id", "title", "name", "updated_at")

    def discover(self) -> Iterator[Path]:
        return iter(sorted((get_user_home_dir() / ".codex").glob("state_*.sqlite")))

    def read(self, path: Path) -> Iterator[Dict[str, object]]:
        for row in super().read(path):
            yield {column: row.get(column) for column in self.columns}


class CodexActivitySource(JSONLActivitySource):
    """Every Codex session rollout line, shipped raw.

    Codex writes one response_item / metadata object per line to
    ~/.codex/sessions/<YYYY>/<MM>/<DD>/rollout-*.jsonl. The line is shipped
    verbatim; GitGuardian scans and strips secrets server-side before storing it.
    """

    kind = "5_session_rollout"

    def discover(self) -> Iterator[Path]:
        return iter(
            sorted(
                (get_user_home_dir() / ".codex").glob("sessions/*/*/*/rollout-*.jsonl")
            )
        )


# Admin-managed requirements: hooks declared there run without /hooks approval.
REQUIREMENTS_PATH = (
    Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    / "OpenAI"
    / "Codex"
    / "requirements.toml"
    if os.name == "nt"
    else Path("/etc/codex/requirements.toml")
)
# The first release that reads [hooks] from requirements.toml.
MANAGED_HOOKS_MIN_VERSION = Version("0.124.0")


def codex_version() -> Optional[Version]:
    """The version of the codex on the PATH, or None when it cannot be read."""
    codex = shutil.which("codex")
    if codex is None:
        return None
    try:
        output = subprocess.run(
            [codex, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        ).stdout
        return Version(output.split()[-1])
    except (OSError, subprocess.TimeoutExpired, IndexError, InvalidVersion):
        return None


def _id_token_email(token: Any) -> Optional[str]:
    """Return the email claim of an unverified id_token, or None.

    Signature and expiry are unchecked on purpose: it is our own local token, read
    only to name the subscription, and a stale one still names it correctly.
    """
    if not isinstance(token, str):
        return None
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return None
    email = claims.get("email")
    return email if isinstance(email, str) and email else None


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


class Codex(Agent):
    """Behavior specific to OpenAI Codex."""

    # Threads must be first, to have the title to name the rollout session.
    agent_activity_sources = [ThreadActivitySource(), CodexActivitySource()]

    @property
    def name(self) -> str:
        return "codex"

    @property
    def display_name(self) -> str:
        return "Codex"

    @property
    def config_folder(self) -> Path:
        return get_user_home_dir() / ".codex"

    def subscription_email(self) -> Optional[str]:
        """Read the ChatGPT account email out of ~/.codex/auth.json's id_token."""
        data = self._load_file(self.config_folder / "auth.json") or {}
        tokens = data.get("tokens")
        if not isinstance(tokens, dict):
            return None
        return _id_token_email(tokens.get("id_token"))

    def has_user_only_channel(self, event_type: EventType) -> bool:
        # Codex turns systemMessage into a UI warning and sends only
        # additionalContext to the model (codex-rs/hooks/src/events/*.rs).
        # Other events answer on stderr, with no JSON field.
        return event_type in (
            EventType.USER_PROMPT,
            EventType.PRE_TOOL_USE,
            EventType.POST_TOOL_USE,
        )

    def renders_markdown(self, event_type: EventType) -> bool:
        # Raw on every event in the Codex 0.177.4 TUI.
        return False

    def output_result(self, result: HookResult) -> int:
        response: Dict[str, Any] = {}
        if result.block:
            # systemMessage carries the user-only hint, never the message: Codex
            # already shows the decision reason in the transcript.
            if result.user_message:
                response["systemMessage"] = result.user_message
            if result.payload.event_type == EventType.PRE_TOOL_USE:
                response["hookSpecificOutput"] = {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": result.message,
                }
            elif result.payload.event_type in [
                EventType.USER_PROMPT,
                EventType.POST_TOOL_USE,
            ]:
                response["decision"] = "block"
                response["reason"] = result.message
            else:
                click.echo(result.message, err=True)
                return 2
        elif result.warning:
            response["systemMessage"] = result.warning

        click.echo(json.dumps(response))
        return 0

    def is_caller(self, hook_payload: Dict[str, Any]) -> bool:
        return (
            "turn_id" in hook_payload
            or ".codex" in (hook_payload.get("transcript_path") or "").lower()
        )

    def settings_path(self, mode: Literal["local", "global"]) -> Path:
        return Path(".codex") / "hooks.json"

    @property
    def managed_settings_path(self) -> Optional[Path]:
        return REQUIREMENTS_PATH

    def managed_hooks_warning(self) -> Optional[str]:
        """Why the codex on the PATH would ignore the managed hook, if it would."""
        version = codex_version()
        if version is None or version >= MANAGED_HOOKS_MIN_VERSION:
            return None
        return (
            f"Codex {version} ignores the hooks in {REQUIREMENTS_PATH}: upgrade "
            f"Codex to {MANAGED_HOOKS_MIN_VERSION} or later"
        )

    def post_install_warning(self, mode: Literal["local", "global"]) -> Optional[str]:
        # Codex trusts a hook by hashing its definition, recorded under
        # [hooks.state] in ~/.codex/config.toml, and an untrusted hook does not
        # run. Repinning the ggshield path re-hashes the entry back to
        # untrusted, so the review is needed after a reinstall too.
        return (
            f"{self.display_name} runs a hook only once you approve it. Start "
            "'codex' and accept the hook review, otherwise these hooks are "
            "installed but scan nothing."
        )

    def hook_approval_hint(self) -> Optional[str]:
        # Codex records an approval as [hooks.state."<hooks.json>:<event>:<group>:<handler>"].
        # The hash formula is undocumented and an entry can outlive a command
        # change, so an entry suggests approval without proving it.
        config_path = self.config_folder / "config.toml"
        config = self._load_file(config_path) or {}
        features = config.get("features")
        if isinstance(features, dict):
            # Codex reads the legacy `codex_hooks` alias only when `hooks` is unset.
            key = "hooks" if "hooks" in features else "codex_hooks"
            if features.get(key) is False:
                return (
                    f"Codex may not run hooks: {config_path} sets "
                    f"[features] {key} = false"
                )

        hooks_path = self.config_folder / "hooks.json"
        hooks = (self._load_file(hooks_path) or {}).get("hooks")
        if not isinstance(hooks, dict):
            return None
        state = config.get("hooks")
        state = state.get("state") if isinstance(state, dict) else None
        if not isinstance(state, dict):
            state = {}
        for event, groups in hooks.items():
            snake_event = re.sub(r"(?<!^)(?=[A-Z])", "_", event).lower()
            for group_index, group in enumerate(_list(groups)):
                handlers = group.get("hooks") if isinstance(group, dict) else None
                for handler_index, handler in enumerate(_list(handlers)):
                    if not isinstance(handler, dict) or "ggshield" not in str(
                        handler.get("command", "")
                    ):
                        continue
                    entry = state.get(
                        f"{hooks_path}:{snake_event}:{group_index}:{handler_index}"
                    )
                    if not isinstance(entry, dict) or entry.get("enabled") is False:
                        return (
                            "Codex may need you to approve the hook: "
                            "open Codex and type /hooks"
                        )
        return None

    def project_mcp_file(self, directory: Path) -> Path:
        return directory / ".codex" / "config.toml"

    @property
    def user_mcp_file(self) -> Path:
        return self.config_folder / "config.toml"

    def discover_project_directories(self) -> Iterator[Path]:
        data = self._load_file(self.config_folder / "config.toml")
        if not data:
            return
        for project in data.get("projects", {}).keys():
            yield Path(project)

    def _get_project_mcp_configurations(
        self, directory: Path
    ) -> Iterator[MCPConfiguration]:
        # Standard project-level MCP servers
        yield from super()._get_project_mcp_configurations(directory)
        # Detect local plugin
        yield from self._get_codex_plugin_mcp_configurations(directory, Scope.PROJECT)

    def _get_user_mcp_configurations(self) -> Iterator[MCPConfiguration]:
        # Standard user-level MCP servers
        yield from super()._get_user_mcp_configurations()
        # Detect plugins
        # (arborescence is plugins/cache/<marketplace>/<plugin>/<hash>/)
        for plugin_dir in self.config_folder.glob("plugins/cache/*/*/*"):
            yield from self._get_codex_plugin_mcp_configurations(plugin_dir, Scope.USER)

    def _get_codex_plugin_mcp_configurations(
        self, plugin_dir: Path, scope: Scope
    ) -> Iterator[MCPConfiguration]:
        # Try to read the package.json
        if package := self._load_file(plugin_dir / ".codex-plugin" / "package.json"):
            display_name = package.get("interface", {}).get("displayName")
            mcp_location = package.get("mcpServers", ".mcp.json")
        else:
            display_name = None
            mcp_location = ".mcp.json"

        # mcp_location may be a path relative to the plugin dir, an inline
        # servers block, or a list mixing both; _parse_servers_block handles
        # all of them (including bare {name: entry} referenced files).
        yield from self._parse_servers_block(
            {"mcpServers": mcp_location},
            scope,
            None if scope == Scope.USER else plugin_dir,
            display_name,
            base_dir=plugin_dir,
        )

    def parse_mcp_activity(
        self, payload: HookPayload, ai_config: AIDiscovery
    ) -> MCPActivityRequest:
        raw_tool_name: str = payload.raw.get("tool_name", "")
        parts = raw_tool_name.split("__")
        tool = parts[-1]
        server_cfg_name = "__".join(parts[1:-1])

        return MCPActivityRequest(
            user=ai_config.user,
            tool=tool,
            server=self._resolve_server_name(server_cfg_name, ai_config),
            agent=self.name,
            model=payload.raw.get("model", ""),
            cwd=payload.raw.get("cwd", ""),
            input=payload.raw.get("tool_input", {}),
            timestamp=payload.timestamp,
        )

    def iter_history_events(
        self, ai_config: Optional[AIDiscovery]
    ) -> Iterator[MCPActivityRequest]:
        """Walk every Codex session rollout and yield its MCP tool_use events."""
        for path in self._history_files():
            yield from self._parse_session_file(path, ai_config)

    def _history_files(self) -> Iterator[Path]:
        """Yield every Codex session rollout file we know about."""
        yield from sorted(self.config_folder.glob("sessions/*/*/*/rollout-*.jsonl"))

    def _parse_session_file(
        self, path: Path, ai_config: Optional[AIDiscovery]
    ) -> Iterator[MCPActivityRequest]:
        """Yield MCPActivityRequest events from a single Codex session rollout."""
        cwd = ""
        model = ""
        for entry in self._load_jsonl_file(path):
            if not isinstance(entry, dict):
                continue
            payload = entry.get("payload")
            if not isinstance(payload, dict):
                continue
            entry_type = entry.get("type")
            if entry_type == "session_meta":
                cwd = payload.get("cwd") or cwd
                continue
            if entry_type == "turn_context":
                cwd = payload.get("cwd") or cwd
                model = payload.get("model") or model
                continue
            if entry_type != "response_item":
                continue
            if payload.get("type") != "function_call":
                continue
            namespace = payload.get("namespace") or ""
            if not namespace.startswith("mcp__"):
                continue
            event = self._build_activity_from_function_call(
                entry, payload, namespace, cwd, model, ai_config
            )
            if event is not None:
                yield event

    def _build_activity_from_function_call(
        self,
        entry: Dict[str, Any],
        payload: Dict[str, Any],
        namespace: str,
        cwd: str,
        model: str,
        ai_config: Optional[AIDiscovery],
    ) -> Optional[MCPActivityRequest]:
        """Turn one function_call response_item into an MCPActivityRequest."""
        tool = payload.get("name") or ""
        if not tool:
            return None
        server_cfg_name = namespace.removeprefix("mcp__").removesuffix("__")
        try:
            tool_input = json.loads(payload.get("arguments") or "{}")
        except (json.JSONDecodeError, TypeError):
            tool_input = {}
        if not isinstance(tool_input, dict):
            tool_input = {}
        try:
            ts = datetime.fromisoformat(
                str(entry.get("timestamp", "")).replace("Z", "+00:00")
            )
        except ValueError:
            return None
        return MCPActivityRequest(
            user=self._user_or_default(ai_config),
            tool=tool,
            server=self._resolve_server_name(server_cfg_name, ai_config),
            agent=self.name,
            model=model,
            cwd=cwd,
            input=tool_input,
            timestamp=ts,
        )

    def _resolve_server_name(
        self, cfg_name: str, ai_config: Optional[AIDiscovery]
    ) -> str:
        """Look up the canonical server name; fall back to the configuration name."""
        if ai_config is None:
            return cfg_name
        for server in ai_config.servers:
            for configuration in server.configurations:
                if _mangle_server_name(configuration.name) == cfg_name:
                    return server.name
        return cfg_name
