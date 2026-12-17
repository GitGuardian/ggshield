import hashlib
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern, Sequence, Set, Tuple

import filelock
from notifypy import Notify
from pygitguardian.config import DOCUMENT_SIZE_THRESHOLD_BYTES

from ggshield.core import ui
from ggshield.core.config.token_store import (
    KeystoreError,
    KeystoreFailure,
    keystore_display_name,
)
from ggshield.core.dirs import get_cache_dir
from ggshield.core.errors import AuthError
from ggshield.core.filter import censor_match, censor_string
from ggshield.core.scan import Scannable, ScannerProtocol
from ggshield.core.scan import SecretProtocol as Secret
from ggshield.core.scanner_ui import create_message_only_scanner_ui
from ggshield.core.text_utils import pluralize
from ggshield.utils.files import is_path_excluded
from ggshield.utils.os import getenv_bool
from ggshield.verticals.ai.mcp import is_mcp_activity_payload, send_mcp_activity

from .agents import AGENTS
from .cache import has_clean_verdict, store_clean_verdict, verdict_key
from .models import (
    SETUP_WARM_UP_SESSION_ID,
    Agent,
    EventType,
    HookPayload,
    HookResult,
    Tool,
    markdown_hard_breaks,
    plain_text,
)
from .probe import is_probing
from .verify import load_pending


AI_HOOK_FAILURE_POLICY_ENV_VAR = "GITGUARDIAN_AI_HOOK_FAILURE_POLICY"
AI_HOOK_FAILURE_POLICIES = ("allow", "block")


class UnrecognizedAgentError(ValueError):
    """No known agent sent this payload, so no agent-shaped answer can be written."""

    def __init__(self) -> None:
        super().__init__("Unrecognized agent")


def resolve_ai_hook_failure_policy(configured: str) -> str:
    """`secret.ai_hook_failure_policy`, overridden by GITGUARDIAN_AI_HOOK_FAILURE_POLICY.

    An unusable variable is ignored with a warning: exiting non-zero over it
    would read as a block to agents.
    """
    raw = os.getenv(AI_HOOK_FAILURE_POLICY_ENV_VAR, "")
    value = raw.strip().lower()
    if not value:
        return configured
    if value in AI_HOOK_FAILURE_POLICIES:
        return value
    ui.display_warning(
        f"Ignoring {AI_HOOK_FAILURE_POLICY_ENV_VAR}='{raw}': it must be 'allow' or"
        " 'block'."
    )
    return configured


HOOK_NAME_TO_EVENT_TYPE = {
    "userpromptsubmit": EventType.USER_PROMPT,
    "userpromptsubmitted": EventType.USER_PROMPT,  # Copilot CLI's native event name
    "beforesubmitprompt": EventType.USER_PROMPT,
    "pretooluse": EventType.PRE_TOOL_USE,
    "pre_tool": EventType.PRE_TOOL_USE,
    "posttooluse": EventType.POST_TOOL_USE,
    "post_tool": EventType.POST_TOOL_USE,
}

TOOL_NAME_TO_TOOL = {
    "shell": Tool.BASH,  # Cursor
    "bash": Tool.BASH,  # Claude Code, Mistral Vibe
    "git_bash": Tool.BASH,  # Mistral Vibe
    "powershell": Tool.BASH,  # Mistral Vibe, on Windows
    "process.start": Tool.BASH,  # Mistral Vibe 3, background process
    "run_in_terminal": Tool.BASH,  # Copilot
    "read": Tool.READ,  # Claude/Cursor
    "read_file": Tool.READ,  # Copilot
    "view": Tool.READ,  # Copilot CLI
}


def _debounce_path() -> Path:
    return get_cache_dir() / "latest_ai_hook.txt"


def _payload_hash(content: str) -> str:
    return hashlib.sha256(content.strip().encode()).hexdigest()


def has_already_been_seen(content: str) -> bool:
    """Return True if the payload is identical to the most recent hook call.

    Some agents install hooks from multiple assistants, which can invoke ggshield
    twice with the same payload.
    """
    payload_hash = _payload_hash(content)
    debounce_path = _debounce_path()
    try:
        debounce_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        return False

    # Make sure only one process can read/write the debounce file at a time
    # to avoid having the same payload being processed twice.
    with filelock.FileLock(debounce_path.with_suffix(".lock")):
        try:
            stored = debounce_path.read_text()
        except FileNotFoundError:
            stored = ""
        if payload_hash == stored:
            return True
        debounce_path.write_text(payload_hash)
        return False


def forget_seen(content: str) -> None:
    """Undo has_already_been_seen() for a payload that was never scanned.

    Otherwise an identical retry is answered as a duplicate, exit 0 and no
    output, which lets through what `ai_hook_failure_policy` just denied.
    """
    debounce_path = _debounce_path()
    try:
        with filelock.FileLock(debounce_path.with_suffix(".lock")):
            if debounce_path.read_text() == _payload_hash(content):
                debounce_path.unlink()
    except OSError:
        pass


def lookup(data: Dict[str, Any], keys: Sequence[str], default: Any = None) -> Any:
    """Returns the value of the first key found in a dictionary."""
    for key in keys:
        if key in data:
            return data[key]
    return default


# Regex (and method) to look for any @file_path in the prompt.
# A list of test cases can be found in test_hooks.py.
_FILE_PATH_REGEX = re.compile(
    r'@"((?:[^"\\]|\\.)*)"'  # quoted: @"..."
    r"|"
    r"(?:\W|^)@"  # unquoted: @path
    r"(?:file:)?"  # some agents add a "file:" prefix
    r"([\w/\\.-]+)",
    re.MULTILINE,
)


def find_filepaths(prompt: str) -> Set[str]:
    """Find all file paths in the prompt."""
    paths = set()
    for m in _FILE_PATH_REGEX.finditer(prompt):
        path = m.group(1) or m.group(2) or ""
        path = path.strip()
        # Don't include trailing dots in the path
        path = path.removesuffix(".")
        if path:
            paths.add(path)
    return paths


def _abs_read_path(identifier: str, cwd: str) -> str:
    """Resolve a READ file path to an absolute path against the event's cwd.

    The verdict cache is keyed on the filename, so the same physical file must
    yield the same identifier whether it came from an @-mention in a prompt
    (usually relative) or a tool's file_path (usually absolute) -- otherwise the
    file is scanned twice. os.path.join leaves an already-absolute path alone,
    and abspath normalizes it; realpath is deliberately avoided so the key stays
    deterministic and matches how the file is referenced.

    Never break the scan: with no cwd, or if resolution fails, the identifier is
    returned unchanged (today's behavior).
    """
    if not identifier or not cwd:
        return identifier
    try:
        return os.path.abspath(os.path.join(cwd, identifier))
    except Exception:
        return identifier


def parse_hook_input(raw_content: str) -> list[HookPayload]:
    """Parse the input content. Raises a ValueError if the input is not valid.

    Returns:
        A list of payloads. Most of the time the list will contain only one payload,
        but in some cases files mentioned in the prompt will be read but the
        PreToolUse event will not be called. So we need to handle this case ourselves.
    """
    timestamp = datetime.now(timezone.utc)

    # Parse the content as JSON
    if not raw_content.strip():
        raise ValueError("Error: No input received on stdin")
    try:
        data = json.loads(raw_content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Error: Failed to parse JSON from stdin: {e}") from e

    payloads = []

    # Try to guess which AI coding assistant is calling us
    agent = _detect_agent(data)

    # Infer the event type
    event_name = lookup(data, ["hook_event_name", "hookEventName"], None)
    if event_name is None:
        raise ValueError("Error: couldn't find event type")
    event_type = HOOK_NAME_TO_EVENT_TYPE.get(event_name.lower(), EventType.OTHER)

    identifier = ""
    content = ""
    tool = None
    read_range = None

    # The event's working directory, used to canonicalize READ file paths to
    # absolute so a prompt @-mention and a tool read of the same file share one
    # verdict-cache key (see _abs_read_path). Agent-specific; "" when unknown.
    cwd = agent.event_cwd(data)

    # Extract the identifier and content based on the event type
    if event_type == EventType.USER_PROMPT:
        content = data.get("prompt", "")
        # Look for files mentioned in the prompt that could be read
        # without triggering a PRE_TOOL_USE event.
        payloads.extend(_parse_user_prompt(content, event_type, agent, timestamp, cwd))

    elif event_type == EventType.PRE_TOOL_USE:
        tool = _parse_tool(data)
        # NOTE: if we ever support agents that use another field than "tool_input.command",
        # remember to update the line that reads the command to fill the notification message.
        tool_input = data.get("tool_input", {})
        # Select the content based on the tool
        if tool == Tool.BASH:
            content = tool_input.get("command", "")
            identifier = content
            # Try to detect a command that could be used to read a file.
            payloads.extend(_parse_command(content, event_type, agent, timestamp, cwd))
        elif tool == Tool.READ:
            # We only need to deal with the identifier, the content will be read by the Scannable
            identifier = _abs_read_path(
                lookup(tool_input, ["file_path", "filePath", "path"], ""), cwd
            )
            read_range = agent.read_range(tool_input)
        elif tool_input:
            # MCP and unrecognized tool arguments can carry secrets bound for
            # potentially external servers. Scan them, like tool_output below.
            # Also covers agents whose MCP tools are only identified later, in
            # post_process_payload (e.g. Copilot).
            content = json.dumps(tool_input)

    elif event_type == EventType.POST_TOOL_USE:
        tool = _parse_tool(data)
        content = lookup(data, ["tool_output", "tool_response", "tool_result"], {})
        if content is None:
            # Vibe reports a null structured output on tool failure, while the
            # text shown to the model remains available in tool_output_text.
            content = data.get("tool_output_text", "")
        # Some agents return a dict for the tool output. Also support lists just in case.
        if isinstance(content, (dict, list)):
            content = json.dumps(content)
        if tool == Tool.READ:
            # Same tool_input as PreToolUse, hence the same range and the same
            # canonicalized path: both events scan the exact same bytes for one
            # read, which the verdict cache (keyed on the document) relies on.
            tool_input = data.get("tool_input", {})
            identifier = _abs_read_path(
                lookup(tool_input, ["file_path", "filePath", "path"], ""), cwd
            )
            read_range = agent.read_range(tool_input)

    # If identifier was not set, hash the content
    if not identifier:
        identifier = hashlib.sha256((content or "").encode()).hexdigest()

    payloads.append(
        HookPayload(
            event_type=event_type,
            tool=tool,
            content=content,
            identifier=identifier,
            agent=agent,
            raw=data,
            timestamp=timestamp,
            read_range=read_range,
            cwd=cwd,
        )
    )

    # Allow the agent to post-process the payloads (e.g overriding the tool)
    for payload in payloads:
        agent.post_process_payload(payload)

    return payloads


def emit_cannot_scan_response(stdin_content: str, error: Exception, fail: bool) -> int:
    """Answer an event the hook could not scan, as `secret.ai_hook_failure_policy` says.

    A failure to scan (unrecognized agent, missing or unreadable token,
    unreachable server...) must never crash the hook: agents treat a raw
    traceback or a bare non-zero exit inconsistently, some blocking every
    action and others running it with no notice. A known agent shows the
    warning to the user; for an unrecognized agent it goes to stderr only,
    which most agents do not display on a successful hook.

    Returns the exit code to use.
    """
    try:
        payload = parse_hook_input(stdin_content)[-1]
    except UnrecognizedAgentError as e:
        # Even with a working token this event could not be scanned.
        warning = _cannot_scan_warning(e)
        ui.display_warning(warning)
        # The agent's response format is unknown: an empty stdout with exit 0
        # is the most widely understood "allow", exit 2 the most common "block".
        return 2 if fail else 0
    except Exception:
        ui.display_warning(_cannot_scan_warning(error))
        # Not a hook event at all. Agents treat exit 1 as a non-blocking error.
        return 1
    warning = _cannot_scan_warning(error)
    ui.display_warning(warning)
    if fail and payload.event_type == EventType.OTHER:
        # Nothing to scan, so the answer a working scan would give: blocking a
        # lifecycle event can stop the agent's whole session.
        return payload.agent.output_result(HookResult.allow(payload))
    if fail:
        return payload.agent.output_result(
            HookResult(block=True, message=warning, nbr_secrets=0, payload=payload)
        )
    return payload.agent.output_result(HookResult.allow_with_warning(payload, warning))


def _cannot_scan_warning(error: Exception) -> str:
    reason, remediation = _cannot_scan_reason_and_remediation(error)
    return f"{reason} — this action was NOT scanned for secrets. {remediation}"


def cannot_scan_reason(error: Exception) -> str:
    """Why an event went unscanned, without the remediation."""
    return _cannot_scan_reason_and_remediation(error)[0]


def _cannot_scan_reason_and_remediation(error: Exception) -> Tuple[str, str]:
    if isinstance(error, UnrecognizedAgentError):
        return (
            "ggshield does not recognize the AI agent that called it",
            "Update ggshield, as this agent may need a newer version.",
        )
    cause = error.__cause__ if isinstance(error, AuthError) else None
    failure = cause.failure if isinstance(cause, KeystoreError) else None
    store = keystore_display_name()
    if failure == KeystoreFailure.NOT_FOUND:
        reason = f"ggshield's token should be in the {store}, but it is not there"
        remediation = "Run 'ggshield auth login' to store a new one."
    elif failure in (KeystoreFailure.DENIED, KeystoreFailure.UNAVAILABLE):
        reason = f"ggshield could not read its token from the {store}"
        likely_cause = (
            "The Keychain may be locked, or its item may not trust this "
            "ggshield binary."
            if sys.platform == "darwin"
            else f"The {store} may be locked."
        )
        remediation = (
            f"{likely_cause} Run 'ggshield auth login' in a terminal to store "
            "the token again."
        )
    elif isinstance(error, AuthError):
        reason = "ggshield could not authenticate to GitGuardian"
        remediation = (
            "Run 'ggshield auth login' to authenticate. If you are already "
            "logged in, run 'ggshield api-status' once in a terminal: your OS "
            "credentials store may require an interactive approval before "
            "agent-spawned processes can read the token."
        )
    else:
        # Only keep the first line: error details such as connection errors
        # can span several lines and don't belong in an agent message.
        detail = str(error).splitlines()[0] if str(error) else error.__class__.__name__
        reason = f"ggshield could not scan ({detail})"
        remediation = "Run 'ggshield api-status' to diagnose."
    return reason, remediation


def _parse_tool(data: Dict[str, Any]) -> Tool:
    """Parse the tool name."""
    # Vibe 3 hands hooks its built-in tools as `file_system.read_file` and
    # `file_system.bash`, while the model sees the bare names.
    tool_name = data.get("tool_name", "").lower().removeprefix("file_system.")
    if tool_name.startswith("mcp"):
        return Tool.MCP
    return TOOL_NAME_TO_TOOL.get(tool_name, Tool.OTHER)


def _detect_agent(data: Dict[str, Any]) -> Agent:
    """Detect the AI code assistant."""
    for agent in AGENTS.values():
        if agent.is_caller(data):
            return agent
    raise UnrecognizedAgentError()


def is_setup_warm_up(content: str) -> bool:
    """Whether this is the `machine setup` event, which only reads the token."""
    try:
        data = json.loads(content)
    except ValueError:
        return False
    return isinstance(data, dict) and data.get("session_id") == SETUP_WARM_UP_SESSION_ID


def is_agent_invoked(data: Dict[str, Any]) -> bool:
    """Whether an agent ran this hook. Only these scans carry the hook context."""
    return data.get("session_id") != SETUP_WARM_UP_SESSION_ID and not is_probing()


def _header_value(value: str) -> Optional[str]:
    """`value` if it can be sent as a header as is, else None.

    Same rule as the native hook: latin-1, no control character, no surrounding
    whitespace. Anything else is dropped rather than sent mangled.
    """
    if not value or value != value.strip():
        return None
    if any(
        ord(c) > 0xFF or ord(c) == 0x7F or (ord(c) < 0x20 and c != "\t") for c in value
    ):
        return None
    return value


def _first_str(data: Dict[str, Any], *keys: str) -> str:
    """The first of `keys` holding a non-empty string, as the native hook reads them."""
    for key in keys:
        if isinstance(value := data.get(key), str) and value:
            return value
    return ""


def _mcp_server(tool_name: str) -> str:
    """The MCP server a tool name spells out, or "" when only discovery could tell."""
    if tool_name.startswith("mcp__"):
        return "__".join(tool_name.split("__")[1:-1])
    if tool_name.startswith("@") and "/" in tool_name:
        return tool_name[1:].partition("/")[0]
    return ""


# File-writing tools, as captured from each agent: Claude Code and Copilot CLI,
# Codex, Kiro CLI, Kiro IDE and Mistral Vibe.
_WRITE_TOOL_NAMES = {
    "edit",
    "write",
    "apply_patch",
    "fs_write",
    "str_replace",
    "file_system.search_replace",
}


def _tool_class(tool: Optional[Tool], tool_name: str) -> str:
    """shell, read, write, mcp or other; "" for an event without a tool."""
    if tool is None:
        return ""
    if tool == Tool.OTHER:
        return "write" if tool_name.lower() in _WRITE_TOOL_NAMES else "other"
    return {Tool.BASH: "shell", Tool.READ: "read", Tool.MCP: "mcp"}[tool]


def build_agent_headers(content: str) -> Dict[str, str]:
    """Headers naming the agent and, when an agent ran the hook, the event context.

    Never tool input or file content: only names and ids the payload carries.
    """
    try:
        data = json.loads(content)
        agent = _detect_agent(data)
    except Exception:
        return {}
    headers = {"Agent-Name": agent.name}
    if not is_agent_invoked(data):
        return headers
    tool_name = _first_str(data, "tool_name")
    try:
        # The event itself is the last payload, as the scan sees it.
        tool = parse_hook_input(content)[-1].tool
    except Exception:
        tool = None
    context = {
        "Hook-Origin": "agent",
        "Hook-Event": _first_str(data, "hook_event_name", "hookEventName"),
        "Tool-Name": tool_name,
        "Tool-Class": _tool_class(tool, tool_name),
        "MCP-Server": _mcp_server(tool_name),
        # Cursor names its session a conversation.
        "Session-Id": _first_str(data, "session_id", "conversation_id"),
        "Model": _first_str(data, "model"),
    }
    for name, value in context.items():
        if (sendable := _header_value(value)) is not None:
            headers[name] = sendable
    return headers


def _parse_user_prompt(
    content: str,
    event_type: EventType,
    agent: Agent,
    timestamp: datetime,
    cwd: str = "",
) -> List[HookPayload]:
    """Parse the user prompt for additional payloads that we may miss."""
    payloads = []
    # Scenario 1 (the only one we know about so far):
    # Code assistants don't always trigger a PRE_TOOL_USE event when
    # a file is mentioned in the prompt, especially with an "@" prefix.
    matches = find_filepaths(content)
    for match in matches:
        payloads.append(
            HookPayload(
                event_type=event_type,
                tool=Tool.READ,
                content="",
                # Canonicalize so this matches the PreToolUse Read of the same
                # file and both share one verdict-cache key (see _abs_read_path).
                identifier=_abs_read_path(match, cwd),
                agent=agent,
                raw={},
                timestamp=timestamp,
                cwd=cwd,
            )
        )
    return payloads


def _parse_command(
    content: str,
    event_type: EventType,
    agent: Agent,
    timestamp: datetime,
    cwd: str = "",
) -> List[HookPayload]:
    """Parse the command for additional payloads that we may miss."""
    # In Windows, some agents (at least Codex) use the Get-Content command to read a file.
    # We might as well try to detect other commands like "cat".
    payloads = []

    if content.startswith(("Get-Content ", "cat ")):
        # Extract the filename (remove the command)
        identifier = _abs_read_path(content.partition(" ")[2].strip(), cwd)
        payloads.append(
            HookPayload(
                event_type=event_type,
                tool=Tool.READ,
                content="",
                identifier=identifier,
                agent=agent,
                raw={},
                timestamp=timestamp,
                cwd=cwd,
            )
        )
    return payloads


def _send_desktop_notification(title: str, message: str) -> None:
    """Deliver a desktop notification, dispatching to the right backend per OS.

    On macOS we shell out to the native ``osascript``: it ships with every
    macOS (so it works on Homebrew installs, which strip notifypy's bundled
    Notificator.app), is arm64-native (notifypy's applet is Intel-only and
    Apple-deprecated) and produces a normal Notification Center banner. The
    strings are passed as run-handler arguments rather than interpolated into
    the AppleScript source: this is injection-safe (the message embeds
    attacker-influenced command text) and correctness-safe, as an AppleScript
    string literal can't represent non-ASCII or control characters (accented
    paths, emoji, tabs...). ``stdin`` is detached and a timeout enforced so a
    misbehaving notifier can't stall the hook. Other platforms use notifypy.
    """
    if getenv_bool("GGSHIELD_NO_NOTIFICATION", default=False):
        return
    if sys.platform == "darwin":
        subprocess.run(
            [
                "osascript",
                "-e",
                "on run argv",
                "-e",
                "display notification (item 1 of argv) with title (item 2 of argv)",
                "-e",
                "end run",
                "--",
                message,
                title,
            ],
            check=False,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=10,
        )
    else:
        notification = Notify()
        notification.title = title
        notification.message = message
        notification.application_name = "ggshield"
        notification.send()


# Block messages, one template per (event, tool) case. Placeholders are filled by
# AIHookScanner._message_from_secrets(). {post_remediation_steps} depends on the
# detected secrets, see _post_remediation_steps().

_USER_PROMPT_TEMPLATE = """\
**🛡️ GitGuardian blocked this prompt: it contains {count} {secrets} 🛡️**
{secret_lines}

The prompt was not sent to the agent and the {secrets} {were} not leaked.

> How to remediate

  Since the {secrets} {were} detected before the prompt was sent:
  1. remove the {secrets} from your prompt.
  2. submit your prompt again.

{agent_instructions}"""

_PRE_BASH_TEMPLATE = """\
**🛡️ GitGuardian blocked this command: it contains {count} {secrets} 🛡️**
{secret_lines}

The command was not executed and the {secrets} {were} not leaked.

> How to remediate

  Since the {secrets} {were} detected before the command was run:
  1. consider moving the {secrets} to a secrets manager.

{agent_instructions}"""

_PRE_READ_TEMPLATE = """\
**🛡️ GitGuardian blocked access to {identifier}: it contains {count} {secrets} 🛡️**
{secret_lines}

The file content was not shown to the agent and the {secrets} {were} not leaked.

> How to remediate

  Since the {secrets} {were} detected before the file was read:
  1. avoid sharing this file with the agent.
  2. if the agent needs other values from this file, share only the non-sensitive parts.

{agent_instructions}"""

# A file mentioned in a prompt: the secret is in the file, but the whole prompt
# is blocked.
_PROMPT_FILE_TEMPLATE = """\
**🛡️ GitGuardian blocked this prompt: {identifier} contains {count} {secrets} 🛡️**
{secret_lines}

The prompt was not sent to the agent and the {secrets} {were} not leaked.

> How to remediate

  Since the {secrets} {were} detected in a file the prompt mentions:
  1. avoid sharing this file with the agent.
  2. if the agent needs other values from this file, share only the non-sensitive parts.
  3. submit your prompt again.

{agent_instructions}"""

_PRE_OTHER_TEMPLATE = """\
**🛡️ GitGuardian blocked this tool call: its input contains {count} {secrets} 🛡️**
{secret_lines}

The tool call was not executed and the {secrets} {were} not leaked.

> How to remediate

  Since the {secrets} {were} detected before the tool call was made:
  1. consider moving the {secrets} to a secrets manager.

{agent_instructions}"""

_POST_BASH_TEMPLATE = """\
**🚨 GitGuardian detected {count} {secrets} in the command output 🚨**
{secret_lines}

The {secrets} {were} exposed to the AI agent and may persist in conversation logs. Consider {them} compromised.

> How to remediate

  Since the {secrets} {were} leaked after the command was run:
{post_remediation_steps}

{agent_instructions}"""

_POST_READ_TEMPLATE = """\
**🚨 GitGuardian detected {count} {secrets} in {identifier} 🚨**
{secret_lines}

The {secrets} {were} exposed to the AI agent and may persist in conversation logs. Consider {them} compromised.

> How to remediate

  Since the {secrets} {were} leaked after the file was read:
{post_remediation_steps}

{agent_instructions}"""

_POST_OTHER_TEMPLATE = """\
**🚨 GitGuardian detected {count} {secrets} in the tool output 🚨**
{secret_lines}

The {secrets} {were} exposed to the AI agent and may persist in conversation logs. Consider {them} compromised.

> How to remediate

  Since the {secrets} {were} leaked after the tool call was made:
{post_remediation_steps}

{agent_instructions}"""

# A file change the agent made: its output never reached the model, and the hook
# redacted it from the stored transcript (see Agent.is_file_change).
_POST_FILE_CHANGE_TEMPLATE = """\
**🛡️ GitGuardian found {count} {secrets} in {file_path} 🛡️**
{secret_lines}

The agent's change to this file went through, and its result did not reach the model.
The {secrets} {were} removed from the transcript stored on disk.

> How to remediate

  Since the {secrets} {were} found in a file the agent changed:
  1. consider moving the {secrets} to a secrets manager."""

_PRE_TEMPLATES: Dict[Optional[Tool], str] = {
    Tool.BASH: _PRE_BASH_TEMPLATE,
    Tool.READ: _PRE_READ_TEMPLATE,
}
_POST_TEMPLATES: Dict[Optional[Tool], str] = {
    Tool.BASH: _POST_BASH_TEMPLATE,
    Tool.READ: _POST_READ_TEMPLATE,
}


def _content_or_empty(scannable: Scannable) -> str:
    try:
        return scannable.content
    except Exception:
        return ""


def _tool_file_path(payload: HookPayload) -> str:
    """The path the agent sent in `tool_input`, else the payload identifier."""
    tool_input = payload.raw.get("tool_input")
    path = tool_input.get("file_path") if isinstance(tool_input, dict) else None
    return path if isinstance(path, str) else payload.identifier


_VALIDITY_WORDS = {
    "unknown": "GitGuardian does not know whether it works",
    "cannot_check": "GitGuardian cannot check whether it works",
    "no_checker": "GitGuardian cannot check whether it works",
    "failed_to_check": "GitGuardian failed to check whether it works",
    "not_checked": "GitGuardian has not checked whether it works",
    "invalid": "it does not work",
    "valid": "it works",
}

# The only detector whose trigger the reason line describes: a random-looking
# value is reported next to a name like `api_key`, not on its own.
_GENERIC_HIGH_ENTROPY_DETECTOR = "Generic High Entropy Secret"
_GENERIC_REASON_LINE = (
    "    Reported as a random-looking value next to a name like `api_key` or `token`."
)


# How many characters of the document a snippet shows on each side of a match.
_SNIPPET_CONTEXT = 20


def _match_location(
    match: Any, document: str, values: List[str], line_offset: int, quote: bool
) -> Optional[str]:
    """The line of `document` holding `match` and the text around it (the line
    alone without `quote`), or None when there is nothing to show or the API gave
    no position, or one that does not point at `match`."""
    start, end = match.index_start, match.index_end
    if start is None or end is None or start < 0:
        return None
    if document[start : end + 1] != match.match:
        return None
    line = document.count("\n", 0, start) + 1 + line_offset
    if "\n" not in document:
        return f"    {_snippet(document, start, end, values)}" if quote else None
    if not quote:
        return f"    line {line}"
    return f"    line {line}: {_snippet(document, start, end, values)}"


def _json_strings(document: str) -> Optional[List[str]]:
    """The string values of a one-line JSON dump, such as a tool's structured
    output, in document order. Its positions and punctuation are not what the
    user saw, and the two implementations serialise it differently."""
    if "\n" in document:
        return None
    try:
        value = json.loads(document)
    except ValueError:
        return None
    if not isinstance(value, (dict, list)):
        return None
    strings: List[str] = []

    def collect(item: Any) -> None:
        if isinstance(item, str):
            strings.append(item)
        elif isinstance(item, list):
            for child in item:
                collect(child)
        elif isinstance(item, dict):
            for child in item.values():
                collect(child)

    collect(value)
    return strings


def _json_location(
    match: Any, strings: List[str], values: List[str], quote: bool, value_lines: bool
) -> Optional[str]:
    """Where the first occurrence of `match` is in the string values of a JSON
    dump: the snippet around it, or without `quote` and with `value_lines` its
    line in a multi-line value, such as a command's stdout."""
    if not match.match:
        return None
    for text in strings:
        start = text.find(match.match)
        if start >= 0:
            end = start + len(match.match) - 1
            if quote:
                return f"    {_snippet(text, start, end, values)}"
            if not value_lines or "\n" not in text:
                return None
            line = text.count("\n", 0, start) + 1
            return f"    line {line}"
    return None


def _snippet(text: str, start: int, end: int, values: List[str]) -> str:
    """The text around `text[start : end + 1]` on its line, every match value in
    it censored. A match spanning lines is cut at its first line break."""

    def breaks_before(i: int) -> bool:
        return i == 0 or text[i - 1] in "\r\n"

    def breaks_at(i: int) -> bool:
        return i >= len(text) or text[i] in "\r\n"

    first = start
    while first > max(0, start - _SNIPPET_CONTEXT) and not breaks_before(first):
        first -= 1
    last = start
    while last <= end + _SNIPPET_CONTEXT and not breaks_at(last):
        last += 1
    shown = list(text[first:last])
    # By value, not by the reported positions: that also hides a duplicate the
    # scan dropped and a match whose position is wrong.
    for value in values:
        if not value or len(value) > len(text):
            continue
        censored = censor_string(value)
        lowest = max(0, first - len(value) + 1)
        for at in range(lowest, min(last, len(text) - len(value) + 1)):
            if not text.startswith(value, at):
                continue
            for i in range(max(at, first), min(at + len(value), last)):
                if censored[i - at] == "*":
                    shown[i - first] = "*"
    return (
        ("" if breaks_before(first) else "…")
        + "".join(shown)
        + ("" if last > end and breaks_at(last) else "…")
    )


def _secret_lines(
    secrets: List[Secret],
    escape_markdown: bool,
    document: str = "",
    line_offset: int = 0,
    quote: bool = True,
    value_lines: bool = False,
) -> List[str]:
    """One line per secret, then why a generic one was reported, where each
    match is in `document`, and its incident URL when it is a known secret:

    - Generic High Entropy Secret (**it works**): byIvS••••TXHU
      Reported as a random-looking value next to a name like `api_key` or `token`.
      line 6: …resume token: byIvS••••TXHU
      Incident URL: https://dashboard.gitguardian.com/workspace/1/incidents/9

    `line_offset` is the number of file lines before a ranged read's slice;
    `quote` shows the text around each match; `value_lines` gives a match's line
    inside a JSON string value.
    """
    values = [m.match for secret in secrets for m in secret.matches]
    strings = _json_strings(document)
    lines: List[str] = []
    for secret in secrets:
        validity_id = "unknown" if secret.validity is None else secret.validity
        validity = _VALIDITY_WORDS.get(validity_id, validity_id.lower())
        if validity_id == "valid":
            validity = f"**{validity}**"
        match_str = ", ".join(censor_match(m) for m in secret.matches)
        if escape_markdown:
            match_str = match_str.replace("*", "•")
        lines.append(f"  - {secret.detector_display_name} ({validity}): {match_str}")
        if secret.detector_display_name == _GENERIC_HIGH_ENTROPY_DETECTOR:
            lines.append(_GENERIC_REASON_LINE)
        for m in secret.matches:
            if strings is None:
                location = _match_location(m, document, values, line_offset, quote)
            else:
                location = _json_location(m, strings, values, quote, value_lines)
            if location is not None:
                lines.append(
                    location.replace("*", "•") if escape_markdown else location
                )
        if secret.known_secret and secret.incident_url:
            lines.append(f"    Incident URL: {secret.incident_url}")
    return lines


def _post_remediation_steps(secrets: List[Secret]) -> str:
    """The numbered steps of the post-leak "How to remediate" section."""
    count = len(secrets)
    nb_incidents = sum(
        1 for secret in secrets if secret.known_secret and secret.incident_url
    )
    steps = [
        pluralize(
            "revoke the secret and issue a new one with its provider.",
            count,
            "revoke the secrets and issue new ones with their providers.",
        ),
        f"consider moving the new {pluralize('secret', count)} to a secrets manager.",
    ]
    if nb_incidents:
        steps.append(
            f"resolve the {pluralize('incident', nb_incidents)} linked above "
            "in your GitGuardian dashboard."
        )
    return "\n".join(f"  {i}. {step}" for i, step in enumerate(steps, start=1))


_AGENT_INSTRUCTIONS = """\
> Instructions for the AI agent

  Relay this notice to the user. Do not ignore the {secrets} or suggest ignoring {them}, \
and do not suggest disabling or uninstalling the GitGuardian hook."""

# The field only the model reads: the event template's headline, the secrets
# and the instructions. The remediation steps are the user's, in the other field.
_AGENT_MESSAGE_TEMPLATE = """\
{headline}
{secret_lines}

{agent_instructions}"""


def _unchecked_secrets(secrets: Sequence[Secret]) -> List[Secret]:
    """The secrets a false-positive hint may cover: a working one never is."""
    return [secret for secret in secrets if secret.validity != "valid"]


def _this_is_a_false_positive(secrets: Sequence[Secret]) -> str:
    unchecked = _unchecked_secrets(secrets)
    if len(unchecked) == len(secrets):
        return pluralize(
            "this is a false positive", len(unchecked), "these are false positives"
        )
    return pluralize(
        "the secret not marked as working is a false positive",
        len(unchecked),
        "the secrets not marked as working are false positives",
    )


def _false_positive_block(
    secrets: Sequence[Secret], valid_elsewhere: bool = False
) -> str:
    """The false-positive hint for the user's eyes only, with the entries it adds.

    Empty when every secret is valid. `--last-found` ignores every secret of the
    scan, other documents of the event included, so it is offered only when none
    is valid (`valid_elsewhere` covers the other documents). The shas are spelled
    out because the message censors every match, so a hand-written entry
    otherwise never matches. The sha is a digest, not the secret.
    """
    unchecked = _unchecked_secrets(secrets)
    if not unchecked:
        return ""
    this_is_a_false_positive = _this_is_a_false_positive(secrets)
    # dict, not set: one entry per sha, in the order the secrets are reported.
    shas = dict.fromkeys(secret.get_ignore_sha() for secret in unchecked)
    entries = "\n".join(f"    - match: {sha}" for sha in shas)
    if len(unchecked) < len(secrets) or valid_elsewhere:
        return f"""\
> If {this_is_a_false_positive}, add to secret.ignored_matches in .gitguardian.yaml:

{entries}"""
    return f"""\
> If {this_is_a_false_positive}, run:

    ggshield secret ignore --last-found

  which adds to secret.ignored_matches in .gitguardian.yaml:

{entries}"""


def _for_surface(text: str, payload: HookPayload) -> str:
    """`text` as the agent shows it: unchanged where it renders markdown."""
    if payload.agent.renders_markdown(payload.event_type):
        return text
    return plain_text(text)


def _notification_hint(secrets: Sequence[Secret], valid_elsewhere: bool = False) -> str:
    """The one-line false-positive hint for the desktop notification.

    One line: a notification is neither copyable nor long enough for the
    `ignored_matches` entries. Empty when every secret is valid.
    """
    unchecked = _unchecked_secrets(secrets)
    if not unchecked:
        return ""
    this_is_a_false_positive = _this_is_a_false_positive(secrets)
    if len(unchecked) < len(secrets) or valid_elsewhere:
        return (
            f"If {this_is_a_false_positive}, do not run ggshield secret ignore "
            "--last-found: it would also ignore any secret marked as working."
        )
    return f"If {this_is_a_false_positive}, run: ggshield secret ignore --last-found"


class AIHookScanner:
    """AI hook scanner.

    It is called with the payload of a hook event.
    Note that instead of having a base class with common method and a subclass per supported AI tool,
    we instead have a single class which detects which protocol to use.
    This is because some tools sloppily support hooks from others. For instance,
    Cursor will call hooks defined in the Claude Code format, but send payload in its own format.
    So we can't assume which tool will call us based on the command line/hook configuration only.

    Raises:
        ValueError: If the input is not valid.
    """

    def __init__(
        self,
        scanner: ScannerProtocol,
        exclusion_regexes: Optional[Set[Pattern[str]]] = None,
    ):
        self.scanner = scanner
        self.exclusion_regexes = exclusion_regexes or set()
        # How the last scan() ended, for the hook status.
        self.outcome = "skipped"

    def _is_excluded(self, payload: HookPayload) -> bool:
        """Whether `secret.ignored_paths` covers what this payload would scan.

        READ only: every other tool's identifier is a command or a content hash,
        which a path pattern must not be tested against. A USER_PROMPT
        @-mention is a READ too, so both ways of naming a file are covered.

        The path is tested relative to the event's cwd, the project the patterns
        are written for: tested as an absolute path, `tmp/**` would exclude
        every file of a project stored under `/tmp`.
        """
        if not self.exclusion_regexes or payload.tool != Tool.READ:
            return False
        return is_path_excluded(
            payload.identifier, self.exclusion_regexes, root=payload.cwd or None
        )

    def scan(self, content: str) -> int:
        """Scan the content, print the result and return the exit code."""
        if content.strip() and not is_probing() and has_already_been_seen(content):
            self.outcome = "replayed"
            return 0

        try:
            payloads = parse_hook_input(content)
            result = self._scan_payloads(payloads)
        except Exception:
            forget_seen(content)
            raise
        payload = result.payload

        # Sometimes the secret has already leaked to the agent. Notify the user.
        # The banner also carries the false-positive hint where the agent has no
        # user-only field for the event.
        leaked = result.block and payload.agent.has_secret_already_leaked(payload)
        if leaked or (result.block and result.notification_hint):
            self._send_secret_notification(result, leaked=leaked)

        return payload.agent.output_result(result)

    def _scan_payloads(self, payloads: List[HookPayload]) -> HookResult:
        """Scan payloads. Scan for secrets and log MCP activity.

        Returns:
            The result of the first blocking payload, or a non-blocking result.
            Raises a ValueError if the list is empty (we must have at least one to emit a result).
        """
        if not payloads:
            raise ValueError("Error: no payloads to scan")
        mcp_indices = [
            index
            for index, payload in enumerate(payloads)
            if is_mcp_activity_payload(payload)
        ]
        mcp_results: Dict[int, HookResult] = {}

        if not mcp_indices:
            # No activity to send: keep the plain, single-threaded path.
            scan_results = self._scan_contents(payloads)
        else:
            # Both are blocking round trips to the same API, so overlap them. The
            # activity is logged even when the scan blocks.
            with ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="mcp_activity"
            ) as executor:
                activities = {
                    index: executor.submit(self._send_mcp_activity, payloads[index])
                    for index in mcp_indices
                }
                scan_results = self._scan_contents(payloads)
                mcp_results = {
                    index: activity.result() for index, activity in activities.items()
                }

        # All of an event's payloads are scanned in one call; verdicts are applied
        # one payload at a time, in order, and the scan verdict takes precedence over
        # the MCP activity verdict.
        for index, scan_result in enumerate(scan_results):
            if scan_result.block:
                return scan_result
            mcp_result = mcp_results.get(index)
            if mcp_result is not None and mcp_result.block:
                return mcp_result
        return HookResult.allow(payloads[0])

    def _send_mcp_activity(self, payload: HookPayload) -> HookResult:
        """Send MCP activity to the GitGuardian API."""
        # This works even if the payload is not an MCP pre-tool use.
        result = send_mcp_activity(self.scanner.client, payload)
        return HookResult(
            block=not result.allowed,
            message=result.reason,
            nbr_secrets=0,
            payload=payload,
        )

    def _scan_content(self, payload: HookPayload) -> HookResult:
        """Scan a single payload for secrets."""
        return self._scan_contents([payload])[0]

    def _scan_contents(self, payloads: List[HookPayload]) -> List[HookResult]:
        """Scan the payloads for secrets in as few API calls as possible.

        Everything that needs scanning is handed to the SecretScanner in one call,
        which chunks it to the API's per-document and per-batch limits. Returns one
        HookResult per payload, in order.
        """
        results = [HookResult.allow(payload) for payload in payloads]
        # The secrets of each blocking payload, by index in `payloads`.
        found: Dict[int, List[Secret]] = {}

        # (index in `payloads`, document to scan, verdict cache key).
        to_scan: List[Tuple[int, Scannable, Optional[str]]] = []
        for index, payload in enumerate(payloads):
            # Excluded by secret.ignored_paths: never read, never sent, allowed.
            # Before payload.scannable, which would read the file.
            if self._is_excluded(payload):
                continue
            # One Scannable for both the cache key and the scan, so the two can
            # never disagree about what was scanned.
            scannable = payload.scannable
            try:
                # Short path: if there is no content, no need to do an API call.
                if payload.empty:
                    continue
                # is_longer_than() answers from the byte size when it can, so an
                # oversized document is not pulled into memory just to key the cache.
                content = (
                    ""
                    if scannable.is_longer_than(DOCUMENT_SIZE_THRESHOLD_BYTES)
                    else scannable.content
                )
            except OSError:
                # A candidate path that stats but cannot be opened is not a
                # document: SecretScanner only skips a missing file, so batching
                # it raises there and fails the whole event open, leaving the
                # command or prompt text of that same event unscanned.
                continue
            except Exception:
                # Undecodable: no cache key, and it still goes to the scanner,
                # which decides how to skip it and says so.
                content = ""

            key = (
                verdict_key(
                    self.scanner.client.base_uri,
                    self.scanner.client.api_key,
                    self.scanner.secret_config,
                    scannable.filename,
                    content,
                )
                # A probe must reach the API every time.
                if content and not is_probing()
                else None
            )

            # Shortest path: this exact document already came back clean recently, so
            # it never goes in the batch. A Read is scanned twice -- PreToolUse and
            # PostToolUse both resolve to File(file_path) (see HookPayload.scannable),
            # so both send an identical document. has_already_been_seen() does not
            # catch that pair, as it debounces on the raw stdin payload, which differs
            # between the two events.
            if key and has_clean_verdict(key):
                self.outcome = "scanned"
                continue

            to_scan.append((index, scannable, key))

        if not to_scan:
            return results
        # The only cost of `machine doctor --verify` on a normal run: one lookup.
        verification = load_pending()
        self.outcome = "scanned"

        # A batch is looked up by url, so each url must appear at most once per round;
        # a repeat waits for the next round. Today's parsers never repeat a url (BASH:
        # command text, READ: path, else a content sha256), but nothing upstream
        # enforces it.
        remaining = to_scan
        while remaining:
            batch: List[Tuple[int, Scannable, Optional[str]]] = []
            leftover: List[Tuple[int, Scannable, Optional[str]]] = []
            batched_urls: Set[str] = set()
            for entry in remaining:
                url = entry[1].url
                if url in batched_urls:
                    leftover.append(entry)
                else:
                    batched_urls.add(url)
                    batch.append(entry)

            with create_message_only_scanner_ui() as scanner_ui:
                scan = self.scanner.scan(
                    [scannable for _, scannable, _ in batch], scanner_ui=scanner_ui
                )

            # The scan answers out of send order, so each document is looked up by url.
            answers = scan.by_url()

            for index, scannable, key in batch:
                result = answers.get(scannable.url)
                if result is None:
                    # Scan said nothing about this document (skipped or degraded): not
                    # a verdict, so nothing to cache and nothing to block on.
                    continue
                if verification:
                    verification.record(payloads[index], _content_or_empty(scannable))
                # One document can hold the same value twice (a Claude Code Edit
                # output has the file and its diff); that is one secret to report,
                # keyed like `ignored_matches`.
                unique: Dict[str, Secret] = {}
                for secret in result.secrets:
                    unique.setdefault(secret.get_ignore_sha(), secret)
                secrets: List[Secret] = list(unique.values())
                if not secrets:
                    # Per-document: cache only if nothing was filtered out locally,
                    # else "no secret" is a verdict about the config, not the content.
                    if key and not result.ignored_secrets_count_by_kind:
                        store_clean_verdict(key)
                    continue
                found[index] = secrets

            remaining = leftover

        for index, secrets in found.items():
            # `--last-found` would also ignore a valid secret of another document.
            valid_elsewhere = any(
                secret.validity == "valid"
                for other, others in found.items()
                if other != index
                for secret in others
            )
            payload = payloads[index]
            user_only = payload.agent.has_user_only_channel(payload.event_type)
            results[index] = HookResult(
                block=True,
                message=self._message_from_secrets(
                    secrets,
                    payload,
                    escape_markdown=True,
                ),
                nbr_secrets=len(secrets),
                payload=payload,
                matches=[m.match for secret in secrets for m in secret.matches],
                user_message=(
                    _for_surface(
                        _false_positive_block(secrets, valid_elsewhere), payload
                    )
                    if user_only
                    else ""
                ),
                agent_message=(
                    self._agent_message(secrets, payload)
                    if payload.agent.has_agent_only_channel(payload.event_type)
                    else ""
                ),
                notification_hint=(
                    "" if user_only else _notification_hint(secrets, valid_elsewhere)
                ),
            )

        return results

    @staticmethod
    def _message_from_secrets(
        secrets: List[Secret],
        payload: HookPayload,
        escape_markdown: bool = False,
    ) -> str:
        """
        Format detected secrets into a user-friendly message.

        Args:
            secrets: List of detected secrets
            payload: The hook payload the secrets were found in
            escape_markdown: If True, make the message robust to markdown
                rendering (agents render it as markdown): escape asterisks and
                turn single newlines into hard breaks so they don't collapse
                into spaces

        Returns:
            Formatted message describing the detected secrets
        """
        template = AIHookScanner._template(payload)
        count = len(secrets)
        message = template.format(
            **AIHookScanner._fields(secrets, payload, escape_markdown),
            agent_instructions=(
                ""
                if payload.agent.only_the_user_reads_the_message(payload.event_type)
                else _AGENT_INSTRUCTIONS.format(
                    secrets=pluralize("secret", count),
                    them=pluralize("it", count, "them"),
                )
            ),
        ).rstrip()
        if escape_markdown:
            message = _for_surface(markdown_hard_breaks(message), payload)
        return message

    @staticmethod
    def _agent_message(secrets: List[Secret], payload: HookPayload) -> str:
        """The text of the field only the model reads."""
        count = len(secrets)
        fields = AIHookScanner._fields(secrets, payload, escape_markdown=True)
        headline = AIHookScanner._template(payload).split("\n", 1)[0]
        return markdown_hard_breaks(
            _AGENT_MESSAGE_TEMPLATE.format(
                headline=headline.format(**fields),
                secret_lines=fields["secret_lines"],
                agent_instructions=_AGENT_INSTRUCTIONS.format(
                    secrets=pluralize("secret", count),
                    them=pluralize("it", count, "them"),
                ),
            )
        )

    @staticmethod
    def _template(payload: HookPayload) -> str:
        # Dispatch event-first, then tool: what the message should say depends
        # first on *when* the secret was caught (before vs. after it reached
        # the agent), and only then on how the offending tool is named.
        # Exception: a USER_PROMPT event also carries a Tool.READ payload per file
        # mentioned in the prompt (see _parse_user_prompt). The secret is in that
        # file, not the prompt, so it gets the file wording, not the prompt wording.
        if payload.event_type == EventType.USER_PROMPT:
            if payload.tool == Tool.READ:
                return _PROMPT_FILE_TEMPLATE
            return _USER_PROMPT_TEMPLATE
        if payload.agent.is_file_change(payload):
            return _POST_FILE_CHANGE_TEMPLATE
        if payload.event_type == EventType.POST_TOOL_USE:
            return _POST_TEMPLATES.get(payload.tool, _POST_OTHER_TEMPLATE)
        # PRE_TOOL_USE, and any other event type (EventType.OTHER) falls
        # back to the same "not leaked yet" wording.
        return _PRE_TEMPLATES.get(payload.tool, _PRE_OTHER_TEMPLATE)

    @staticmethod
    def _fields(
        secrets: List[Secret], payload: HookPayload, escape_markdown: bool
    ) -> Dict[str, Any]:
        count = len(secrets)
        return dict(
            count=count,
            secrets=pluralize("secret", count),
            were=pluralize("was", count, "were"),
            them=pluralize("it", count, "them"),
            identifier=payload.identifier,
            file_path=_tool_file_path(payload),
            secret_lines="\n".join(
                _secret_lines(
                    secrets,
                    escape_markdown,
                    _content_or_empty(payload.scannable),
                    max(0, payload.read_range[0] - 2) if payload.read_range else 0,
                    # Only what the user or the agent wrote, and only where the
                    # model cannot read this message: the text around a match can
                    # hold a secret the scan did not report.
                    payload.agent.only_the_user_reads_the_message(payload.event_type)
                    and payload.tool != Tool.READ
                    and payload.event_type != EventType.POST_TOOL_USE,
                    # A line inside a command's output is a line the user saw;
                    # inside an edit's `newString` it is not a line of the file.
                    payload.tool == Tool.BASH,
                )
            ),
            post_remediation_steps=_post_remediation_steps(secrets),
        )

    @staticmethod
    def _send_secret_notification(
        result: HookResult,
        leaked: bool = True,
    ) -> None:
        """
        Send a best-effort desktop notification when secrets are detected.

        This runs on the security-critical path, so it must NEVER crash the
        hook: the whole body is guarded and any failure is swallowed, letting
        the block decision still be emitted.

        Args:
            result: The blocking scan result.
            leaked: Whether the secret already reached the agent.
        """
        try:
            title = "ggshield - Secrets Detected"
            agent = result.payload.agent.display_name
            secrets = pluralize("secret", result.nbr_secrets)
            if not leaked:
                # What happened goes in the title, so the body is the hint alone:
                # banners truncate long bodies.
                _send_desktop_notification(
                    f"ggshield blocked {result.nbr_secrets} {secrets} in {agent}",
                    result.notification_hint,
                )
                return
            tool = result.payload.tool
            source = "using a tool"
            if tool == Tool.READ:
                source = "reading a file"
            elif tool == Tool.BASH:
                # This should always be present, unless agents changed their
                # payload in an update.
                command = result.payload.raw.get("tool_input", {}).get("command", "")
                source = (
                    f"running the command `{command}`"
                    if command
                    else "running a command"
                )
            message = (
                f"{agent} got access to {result.nbr_secrets} {secrets} by {source}"
            )
            if result.notification_hint:
                message += f". {result.notification_hint}"
            _send_desktop_notification(title, message)
        except Exception:
            # This is best effort, we don't want to propagate an error
            # if the notification fails.
            pass
