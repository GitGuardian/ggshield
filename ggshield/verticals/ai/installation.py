import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import MutableMapping
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional, Sequence, Tuple

import click
import tomlkit
from pygitguardian.models import HealthCheckResponse
from tomlkit.exceptions import TOMLKitError
from tomlkit.items import Array


if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from ggshield.core import ui
from ggshield.core.client import create_client_from_config
from ggshield.core.config import Config
from ggshield.core.config.token_store import ALLOW_KEYCHAIN_DIALOG_ENV_VAR
from ggshield.core.dirs import get_user_home_dir
from ggshield.core.errors import UnexpectedError
from ggshield.core.text_utils import pluralize

from .agents import AGENTS, Agent
from .models import SETUP_WARM_UP_SESSION_ID
from .status import mark_configured


@dataclass
class InstallationStats:
    added: int = 0
    already_present: int = 0
    command: str = ""
    # Expected events, by where their hook slot stands. A slot repointed away
    # from a live binary counts in `added`, yet is configured: it scans.
    configured: List[str] = field(default_factory=list)
    missing: List[str] = field(default_factory=list)
    # Slots another command holds, which ggshield leaves in place.
    foreign: List[str] = field(default_factory=list)


@dataclass
class BuildConfigResult:
    agent: Agent
    settings_path: Path
    new_config: MutableMapping[str, Any]
    stats: InstallationStats


_HOOK_ARGS = "secret scan ai-hook"
_HOOK_ARGV = _HOOK_ARGS.split()


def build_hook_command() -> str:
    """Build the AI hook command line written into the agent's settings.

    Pin the hook to the absolute path of the ggshield that is running
    ``install``, rather than a bare ``ggshield``. The hook runs as an
    agent-spawned process whose PATH is neither the user's shell PATH nor stable
    across launch contexts (a terminal-launched agent and a GUI-launched one can
    see different PATHs). On a machine with more than one ggshield install (e.g.
    Homebrew plus an MDM-managed copy on macOS), a bare command can resolve to a
    *different* binary than the one the user authenticated with, which then fails
    to read the stored token.

    How the path is recovered depends on the launch:

    - Frozen standalone bundle (``.pkg``/``.deb``/``.rpm``): ``sys.executable``.
      PyInstaller derives it from the OS, so under the Rust dispatcher it names
      the internal ``ggshield-py`` launcher.
    - Bare name (``ggshield``, the pip/pipx/Homebrew case): the shell does not
      absolutize ``sys.argv[0]``, so resolve it against PATH with
      ``shutil.which``.
    - Explicit or relative path (``/opt/homebrew/bin/ggshield``,
      ``./ggshield``): ``abspath``.

    Whatever comes out, a sibling ``ggshield`` dispatcher wins over it — see
    :func:`_prefer_dispatcher_sibling`.

    Symlinks are left unresolved in the code paths that see them: the
    pip/pipx/Homebrew cases go through ``shutil.which``/``abspath``, which do not
    follow the final symlink, so a stable ``…/bin/ggshield`` launcher keeps
    working across upgrades.

    The frozen path is the one place where a symlink is already gone: the OS
    resolves ``sys.executable`` for PyInstaller, and on the macOS bundle it
    resolves into a *versioned* ``/opt/gitguardian/ggshield-<version>/``
    directory that the next upgrade deletes. A stable launcher
    (``/usr/local/bin/ggshield``, ``/usr/bin/ggshield``) is therefore preferred
    when it resolves to that same binary, so the hook survives upgrades.
    """
    executable = hook_executable()
    if _is_module_invocation(executable):
        # ``python -m ggshield install`` leaves sys.argv[0] at the package's
        # __main__.py. That is a module, not an executable: the file is not
        # marked executable and is not run through the interpreter by the agent,
        # so writing it into the settings produced a hook that never starts -
        # and nothing reported it. Rebuild the command the way the install
        # itself was started.
        return f"{_quote_executable(sys.executable)} -m ggshield {_HOOK_ARGS}"
    return f"{_quote_executable(executable)} {_HOOK_ARGS}"


def _is_module_invocation(executable: str) -> bool:
    """Whether `executable` is the ``__main__.py`` of a ``python -m ggshield`` run.

    The package name is checked too: other tools' ``__main__.py`` reaching this
    point (a test runner, say) must keep the old behaviour rather than be
    rewritten into a ``-m ggshield`` command.
    """
    return (
        not getattr(sys, "frozen", False)
        and os.path.basename(executable) == "__main__.py"
        and os.path.basename(os.path.dirname(executable)) == "ggshield"
    )


def hook_executable() -> str:
    """The ggshield binary the hook should run. See `build_hook_command`."""
    frozen = getattr(sys, "frozen", False)
    if frozen:
        executable = sys.executable
    else:
        argv0 = sys.argv[0]
        if os.path.dirname(argv0):
            executable = os.path.abspath(argv0)
        else:
            # On a PATH miss fall back to abspath, never sys.executable
            # (the Python interpreter, not ggshield).
            executable = shutil.which(argv0) or os.path.abspath(argv0)
    executable = _prefer_dispatcher_sibling(executable)
    # The stable launcher points at the dispatcher, so it can only match once
    # the sibling preference has run. Only the frozen path needs it: elsewhere
    # the path never went through a symlink resolution.
    return _stable_launcher(executable) if frozen else executable


def _prefer_dispatcher_sibling(executable: str) -> str:
    """Return the Rust ``ggshield`` dispatcher next to ``executable``, if any.

    Every install that ships the dispatcher puts it next to the Python entry
    point, under the two names ``ggshield`` and ``ggshield-py``: the standalone
    bundles (where PyInstaller's ``sys.executable`` is the ``ggshield-py``
    launcher) and the platform wheels (where ``ggshield`` execs ``ggshield-py``,
    so by the time Python runs, ``sys.argv[0]`` is ``ggshield-py`` too). Writing
    that Python path into the hook works, but pays the whole Python startup on
    every agent tool call — the one cost the dispatcher exists to remove.

    Installs with no dispatcher (pure wheel, older bundles) keep ``executable``:
    there, it already *is* ``ggshield``.
    """
    dispatcher = os.path.join(
        os.path.dirname(executable),
        "ggshield" + (".exe" if os.name == "nt" else ""),
    )
    if os.path.normpath(dispatcher) != os.path.normpath(executable) and os.access(
        dispatcher, os.X_OK
    ):
        return dispatcher
    return executable


def _stable_launcher(executable: str) -> str:
    """A version-independent launcher for `executable`, or `executable` itself.

    Substitution requires the launcher to resolve to the very same file: on a
    machine carrying several ggshield installs (Homebrew alongside the bundle),
    the other one is a binary the user never authenticated. A launcher that does
    not exist resolves to itself, so the comparison simply fails.
    """
    if os.name == "nt":
        return executable
    target = os.path.realpath(executable)
    for launcher in ("/usr/local/bin/ggshield", "/usr/bin/ggshield"):
        if os.path.realpath(launcher) == target:
            return launcher
    return executable


def _hook_command_executable(command: str) -> Optional[str]:
    """The ggshield path in a hook command, or None when the command is not ours.

    Anything carrying extra arguments is the user's own command, not one we wrote.
    """
    suffix = f" {_HOOK_ARGS}"
    if not command.endswith(suffix):
        return None
    windows = os.name == "nt"
    try:
        # posix=False keeps Windows path separators, which posix mode would eat
        # as escapes; it also keeps the quotes, hence the strip below.
        parts = shlex.split(command[: -len(suffix)], posix=not windows)
    except ValueError:
        # Unbalanced quote in a hand-edited command: not one of ours.
        return None
    if len(parts) != 1:
        return None
    return parts[0].strip('"') if windows else parts[0]


def _entry_command(entry: MutableMapping[str, Any], key: str) -> Optional[str]:
    """The command line a hook entry runs, for an entry in either form.

    An entry in the exec form names the executable in ``key`` and its arguments
    in ``args``. None when ``args`` is not a list of strings.
    """
    command = entry[key]
    args = entry.get("args")
    if args is None:
        return command
    if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        return None
    argv = [command, *args]
    return subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)


def _is_outdated_hook_command(
    existing: str, command: str, form_changed: bool = False
) -> bool:
    """Whether an installed hook command should be repointed at `command`.

    True for a ggshield command whose binary is gone (a versioned bundle
    directory an upgrade removed), or that reaches the same binary through a
    less stable path or in the other form.
    """
    if existing == command and not form_changed:
        return False
    installed = _hook_command_executable(existing)
    new = _hook_command_executable(command)
    if installed is None or new is None:
        return False
    if "ggshield" not in os.path.basename(installed):
        return False
    return not os.path.exists(installed) or os.path.realpath(
        installed
    ) == os.path.realpath(new)


def _quote_executable(path: str) -> str:
    """Quote an executable path for use in a shell-run hook command string."""
    if os.name == "nt":
        # Agents run the command through a shell; quote only when needed to
        # avoid disturbing parsers that don't expect quoting.
        return f'"{path}"' if " " in path else path
    return shlex.quote(path)


def install_hooks(
    name: str, mode: Literal["local", "global"], force: bool = False
) -> int:
    """Install the hooks for the AI hook.

    Args:
        name: Name of the AI coding tool
        mode: Mode of the hook installation
        force: Whether to force the installation

    Returns an error code (0 on success, 1 on failure)
    """
    managed = _managed_hook_path(name) if mode == "global" else None
    # A Codex too old for managed hooks keeps the user copy, its only working hook.
    if managed is not None and not AGENTS[name].managed_hooks_warning():
        # The managed hook already runs for every user: a user copy would run twice.
        _remove_user_hooks(name)
        click.echo(
            f"{AGENTS[name].display_name} hooks managed machine-wide in "
            + click.style(managed, fg="yellow", bold=True)
        )
        mark_configured(name)
        return 0

    result = build_hook_config(name, mode, force)
    settings_path = result.settings_path
    new_config = result.new_config
    stats = result.stats
    display_name = result.agent.display_name
    # Ensure parent directory exists
    settings_path.parent.mkdir(parents=True, exist_ok=True)

    # Write the updated config in the assistant's native format.
    with settings_path.open("w", encoding="utf-8") as f:
        if result.agent.settings_format == "toml":
            f.write(tomlkit.dumps(new_config))
        else:
            json.dump(new_config, f, indent=2)
            f.write("\n")

    # Report what happened
    styled_path = click.style(settings_path, fg="yellow", bold=True)
    if stats.foreign:
        ui.display_warning(
            f"Another command holds the {display_name} hook slot for "
            f"{', '.join(stats.foreign)} in {settings_path}: ggshield left it in "
            "place. Remove it, then run this command again."
        )
    elif stats.added == 0 and stats.already_present > 0:
        click.echo(f"{display_name} hooks already installed in {styled_path}")
    elif stats.added > 0 and stats.already_present > 0:
        click.echo(f"{display_name} hooks updated in {styled_path}")
    else:
        click.echo(f"{display_name} hooks successfully added in {styled_path}")

    if warning := result.agent.post_install_warning(mode):
        ui.display_warning(warning)

    if mode == "global":
        mark_configured(name)
    # A slot another command holds is only warned about: doctor reports it, and one
    # agent must not fail setup, and skip its auth preflight, for every other agent.
    return 0


def _settings_file(agent: Agent, mode: Literal["local", "global"]) -> Path:
    base_dir = get_user_home_dir() if mode == "global" else Path(".")
    return base_dir / agent.settings_path(mode)


def build_hook_config(
    name: str,
    mode: Literal["local", "global"],
    force: bool = False,
    settings_path: Optional[Path] = None,
) -> BuildConfigResult:
    """Build the hook configuration for the AI hook.

    Args:
        name: Name of the AI coding tool
        mode: Mode of the hook installation
        settings_path: Another file to fill, such as the agent's managed settings;
            a .toml one is read as TOML

    Returns the updated hook configuration and statistics
    """

    try:
        agent = AGENTS[name]
    except KeyError:
        raise ValueError(f"Unsupported agent: {name}")

    settings_format = agent.settings_format
    if settings_path is None:
        settings_path = _settings_file(agent, mode)
    elif settings_path.suffix == ".toml":
        settings_format = "toml"

    command = build_hook_command()
    executable = (
        hook_executable()
        if agent.hook_exec_form_on_windows and os.name == "nt"
        else None
    )

    # Load existing config or create new one
    existing_config: MutableMapping[str, Any] = (
        tomlkit.document() if settings_format == "toml" else {}
    )

    if settings_path.exists():
        try:
            with settings_path.open("r", encoding="utf-8") as f:
                if settings_format == "toml":
                    raw_config = f.read()
                    # Two parsers on purpose, don't drop either one:
                    # - tomllib validates. tomlkit silently *repairs* some
                    #   malformed input ("[[hooks]" becomes "[[hooks]]"), so on
                    #   its own it would rewrite a broken file into a different
                    #   one instead of telling the user to fix it.
                    # - tomlkit then builds the editable document, because it is
                    #   the only one of the two that can write back, and it keeps
                    #   the comments and formatting of a file the user hand-edits.
                    tomllib.loads(raw_config)
                    existing_config = tomlkit.parse(raw_config)
                else:
                    existing_config = json.load(f)
        # TOMLKitError, not just its ParseError subclass: a duplicate key in an
        # inline table raises KeyAlreadyPresent, which is not a ParseError.
        except (json.JSONDecodeError, tomllib.TOMLDecodeError, TOMLKitError) as e:
            raise UnexpectedError(
                f"Failed to parse {settings_path}: {e}. "
                "Please fix or remove the file before installing hooks."
            )

    # Track what we did for reporting
    stats = InstallationStats(
        added=0,
        already_present=0,
        command="",
    )

    try:
        stats = _fill_dict(
            config=existing_config,
            template=agent.settings_template,
            command=command,
            overwrite=force,
            stats=stats,
            locator=agent.settings_locate,
            executable=executable,
        )
    except (ValueError, AttributeError, TypeError) as e:
        # The file parsed but does not have the shape we can merge into: a list
        # where an object belongs, or a command that is not a string.
        raise UnexpectedError(
            f"Failed to update {settings_path}: {e}. "
            "Please fix or remove the file before installing hooks."
        )

    return BuildConfigResult(
        agent=agent,
        settings_path=settings_path,
        new_config=existing_config,
        stats=stats,
    )


def _fill_dict(
    config: MutableMapping[str, Any],
    template: Dict[str, Any],
    command: str,
    overwrite: bool,
    stats: InstallationStats,
    locator: Callable[[List[Dict[str, Any]], Dict[str, Any]], Optional[Dict[str, Any]]],
    event: str = "",
    executable: Optional[str] = None,
) -> InstallationStats:
    """
    Recursively fill a dictionary with the template, leaving other keys untouched.

    Inside lists, `locator` finds the object to update, otherwise a new element is
    added. A template list may hold several objects: each is located independently,
    so an agent can declare more than one hook in the same list.

    Args:
        config: The dictionary to fill
        template: The template to use
        command: The command to use
        overwrite: Whether to overwrite existing keys
        stats: The statistics to update
        event: The agent event the current subtree configures
        executable: The executable of `command`, to write the hook in the exec
            form: the executable in the command slot and the arguments in `args`.
            A hook on another live ggshield belongs to the user: only its form
            changes, and only for an executable the exec form can start.
    """
    for key, value in template.items():
        # Dictionary: recurse
        if isinstance(value, dict):
            new_config = config.setdefault(key, {})
            _fill_dict(
                new_config,
                value,
                command,
                overwrite,
                stats,
                locator,
                event,
                executable,
            )
        # List: locate the correct object
        elif isinstance(value, list):
            config_list = config.setdefault(key, [])
            if not isinstance(config_list, list):
                raise ValueError(f"expected a list of objects at '{key}'")
            # Ignore anything that isn't an object: the file is hand-editable and a
            # stray scalar must not crash the install.
            candidates = [item for item in config_list if isinstance(item, dict)]
            for template_item in value:
                if not isinstance(template_item, dict):
                    raise ValueError(f"Expected objects in template list for {key}")
                # A slot's event is the key holding its list (`hooks.PreToolUse`),
                # or the trigger of a top-level hook entry (Kiro, Vibe).
                item_event = event or (
                    template_item.get("trigger") or template_item.get("type") or key
                    if key == "hooks"
                    else key
                )
                existing_value = locator(candidates, template_item)
                if existing_value is not None:
                    # Found it. Continue with this object.
                    _fill_dict(
                        existing_value,
                        template_item,
                        command,
                        overwrite,
                        stats,
                        locator,
                        item_event,
                        executable,
                    )
                else:
                    # Not found. Add a new object.
                    config_list.append(deepcopy(template_item))
                    _fill_dict(
                        config_list[-1],
                        template_item,
                        command,
                        overwrite,
                        stats,
                        locator,
                        item_event,
                        executable,
                    )

        # Scalar value: if template is the string "<COMMAND>", replace it with the command.
        else:
            if key not in config:
                config[key] = value
            # For stats: only the command slot tells us whether ggshield is already
            # installed. Other scalars may legitimately contain "ggshield" — a hook
            # name, for instance — and must not be counted as an existing install.
            cmd = config.get(key, "")
            new_command, new_executable = command, executable
            if value == "<COMMAND>" and isinstance(cmd, str) and "ggshield" in cmd:
                existing = _entry_command(config, key)
                stats.already_present += 1
                if existing is None:
                    stats.missing.append(event)
                else:
                    installed = _hook_command_executable(existing)
                    stats.command = existing
                    live = True
                    form_changed = ("args" in config) != (executable is not None)
                    # An upgrade invalidates a versioned bundle path, and the hook
                    # then fails open: every prompt goes unscanned.
                    if _is_outdated_hook_command(existing, command, form_changed):
                        config[key] = "<COMMAND>"
                        live = bool(installed) and os.path.exists(str(installed))
                    elif (
                        form_changed
                        and not overwrite
                        and installed
                        and "ggshield" in os.path.basename(installed)
                        and (executable is None or installed.lower().endswith(".exe"))
                    ):
                        config[key] = "<COMMAND>"
                        new_command = existing
                        new_executable = None if executable is None else installed
                    (stats.configured if live else stats.missing).append(event)
            elif value == "<COMMAND>":
                # `overwrite` replaces whatever holds the slot.
                held = cmd != "<COMMAND>" and not overwrite
                (stats.foreign if held else stats.missing).append(event)
            # Update if needed
            if overwrite:
                config[key] = value
            if config[key] == "<COMMAND>":
                if new_executable is None:
                    config[key] = new_command
                    config.pop("args", None)
                else:
                    config[key] = new_executable
                    config["args"] = list(_HOOK_ARGV)
                stats.added += 1

    return stats


def are_hooks_installed_globally(agent_name: str) -> Tuple[bool, Optional[str]]:
    """Whether this agent's global settings file holds a ggshield hook for every
    expected event, and the ggshield command found there, if any.

    The command comes back either way, to tell a dead path from a config that
    never had a hook.
    """
    status = hook_file_status(agent_name, "global")
    return status.state == "configured", status.command


HookState = Literal["configured", "partial", "unreadable", "not configured"]


@dataclass
class HookFileStatus:
    """Which expected events of one settings file hold a recognized ggshield command."""

    path: str
    state: HookState
    missing: List[str] = field(default_factory=list)
    # Events whose slot another command holds.
    foreign: List[str] = field(default_factory=list)
    command: Optional[str] = None
    error: str = ""


def hook_file_status(
    agent_name: str, mode: Literal["local", "global"]
) -> HookFileStatus:
    """Read-only check of the agent's hook settings file for ``mode``.

    A working hook in the agent's managed settings stands for the user's own file.
    """
    if mode == "global":
        managed = _managed_hook_path(agent_name)
        if managed is not None:
            return _hook_file_status(agent_name, mode, managed)
    return _hook_file_status(agent_name, mode)


def _hook_file_status(
    agent_name: str,
    mode: Literal["local", "global"],
    settings_path: Optional[Path] = None,
) -> HookFileStatus:
    path = str(settings_path or _settings_file(AGENTS[agent_name], mode))
    try:
        stats = build_hook_config(agent_name, mode, settings_path=settings_path).stats
    except (UnexpectedError, OSError) as exc:
        return HookFileStatus(path, "unreadable", error=str(exc))
    if not stats.missing and not stats.foreign:
        state: HookState = "configured"
    else:
        state = "partial" if stats.configured else "not configured"
    return HookFileStatus(
        path, state, stats.missing, stats.foreign, stats.command or None
    )


def _managed_hook_path(agent_name: str) -> Optional[Path]:
    """The agent's managed settings file, when it holds a working ggshield hook."""
    path = AGENTS[agent_name].managed_settings_path
    if path is None or not path.is_file():
        return None
    status = _hook_file_status(agent_name, "global", path)
    return path if status.state == "configured" else None


def install_managed_hooks(agent_name: str) -> bool:
    """Write the ggshield hook into the agent's managed settings file. False on failure.

    Run as root: the hook then runs for every user without their approval. Keys of
    the file that are not ggshield's stay as they are. Also pins
    ``[features] hooks = true`` so that no user setting turns hooks off.
    """
    agent = AGENTS[agent_name]
    path = agent.managed_settings_path
    assert path is not None
    try:
        result = build_hook_config(agent_name, "global", settings_path=path)
        # [[hooks.<event>]] tables, which an admin reads more easily than the
        # inline arrays tomlkit writes for new lists.
        hooks = tomlkit.table(is_super_table=True)
        for event, groups in result.new_config["hooks"].items():
            if isinstance(groups, Array):
                groups = tomlkit.item(groups.unwrap())
            hooks[event] = groups
        result.new_config["hooks"] = hooks
        result.new_config.setdefault("features", {})["hooks"] = True
        _write_world_readable(path, tomlkit.dumps(result.new_config))
    # TypeError: a `features` key that is not a table.
    except (UnexpectedError, OSError, TypeError) as exc:
        ui.display_warning(
            f"  could not write the managed {agent.display_name} hook: {exc}"
        )
        return False
    click.echo(
        f"  {agent.display_name} hooks managed machine-wide in "
        + click.style(path, fg="yellow", bold=True)
    )
    if warning := agent.managed_hooks_warning():
        ui.display_warning(f"  {warning}")
    return True


def _write_world_readable(path: Path, content: str) -> None:
    """Replace `path` in one step, so the agent never reads half a policy file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.parent.stat().st_mode & 0o777
    if mode & 0o755 != 0o755:
        # Codex fails to start for a user who cannot read this folder, and
        # mkdir's mode is masked by the umask.
        os.chmod(path.parent, mode | 0o755)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _remove_user_hooks(agent_name: str) -> None:
    """Remove the ggshield hook handlers from the user's settings file, if any.

    Only handlers whose command is exactly one ggshield hook command go; other
    handlers, and the groups still holding one, stay.
    """
    path = _settings_file(AGENTS[agent_name], "global")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return  # no file, or none we can safely edit
    events = config.get("hooks") if isinstance(config, dict) else None
    if not isinstance(events, dict):
        return
    changed = False
    for event, groups in list(events.items()):
        if not isinstance(groups, list):
            continue
        kept_groups = []
        for group in groups:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            if isinstance(handlers, list):
                kept = [h for h in handlers if not _is_ggshield_handler(h)]
                if len(kept) != len(handlers):
                    changed = True
                    if not kept:
                        continue
                    group["hooks"] = kept
            kept_groups.append(group)
        if kept_groups:
            events[event] = kept_groups
        else:
            del events[event]
    if not changed:
        return
    try:
        path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        ui.display_warning(
            f"Could not remove the ggshield hook from {path}, so Codex may run it "
            f"twice: {exc}"
        )
        return
    click.echo(f"Removed the ggshield hook from {path}")


def _is_ggshield_handler(handler: Any) -> bool:
    if not isinstance(handler, dict) or not isinstance(handler.get("command"), str):
        return False
    command = _entry_command(handler, "command")
    executable = _hook_command_executable(command) if command else None
    return executable is not None and "ggshield" in os.path.basename(executable)


@dataclass
class AgentHookStatus:
    """The AI hook configuration of one detected assistant.

    ``project`` is the current directory's own hook file. ``disabled_reason`` names
    the setting that turns every hook off, if one does. ``hint`` is a doubt
    that never fails the check, such as a hook the agent may still need the user
    to approve.
    """

    name: str
    display_name: str
    user: HookFileStatus
    project: Optional[HookFileStatus] = None
    disabled_reason: Optional[str] = None
    hint: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.user.state == "configured" and self.disabled_reason is None


def ai_hook_posture(project: bool = True) -> List[AgentHookStatus]:
    """Read-only AI-hook status of each assistant detected on this machine.

    With ``project``, the current directory is checked too. It never writes anything.
    """
    cwd = Path(".")
    statuses = []
    for agent in AGENTS.values():
        if not agent.is_present():
            continue
        status = AgentHookStatus(
            agent.name, agent.display_name, hook_file_status(agent.name, "global")
        )
        status.disabled_reason = agent.hooks_disabled_reason(cwd if project else None)
        if status.user.path == str(agent.managed_settings_path):
            # Managed hooks are trusted by policy: no approval to wait for.
            status.hint = agent.managed_hooks_warning()
        elif status.user.state == "configured":
            status.hint = agent.hook_approval_hint()
        if project:
            local = _settings_file(agent, "local")
            if local.exists() and local.resolve() != Path(status.user.path).resolve():
                local_status = hook_file_status(agent.name, "local")
                # A project file with no hook slot of ours is just its settings.
                if local_status.state != "not configured" or local_status.foreign:
                    status.project = local_status
        statuses.append(status)
    return sorted(statuses, key=lambda status: status.display_name)


_MARKS = {
    "ok": click.style("✓", fg="green"),
    "warn": click.style("!", fg="yellow"),
    "fail": click.style("✗", fg="red"),
}


def _describe_hook_file(status: HookFileStatus, fix: str) -> str:
    if status.state == "configured":
        return "configured"
    if status.state == "unreadable":
        return f"unreadable: {status.error}"
    problems = []
    # A file with no ggshield command is missing every event: only list them
    # beside a partial install or a foreign slot.
    if status.missing and (status.state == "partial" or status.foreign):
        problems.append(f"{', '.join(status.missing)} missing")
    if status.foreign:
        problems.append(
            f"another command holds the hook slot ({', '.join(status.foreign)}) "
            f"in {status.path}, remove it"
        )
    text = status.state + (f": {'; '.join(problems)}" if problems else "")
    return f"{text}. {fix}" if fix else text


def format_hook_status(
    status: AgentHookStatus, fix: str = "Run: ggshield machine setup"
) -> List[str]:
    """One line for the agent, then one per fact about the current directory."""
    user = status.user
    mark = {"configured": "ok", "partial": "warn"}.get(user.state, "fail")
    text = _describe_hook_file(user, fix)
    if user.path == str(AGENTS[status.name].managed_settings_path):
        text += f", managed machine-wide in {user.path}"
    lines = [f"{_MARKS[mark]} {status.display_name}  {text}"]
    if status.disabled_reason:
        lines.append(f"{_MARKS['warn']}   hooks do not run: {status.disabled_reason}")
    if status.hint:
        lines.append(f"{_MARKS['warn']}   hint: {status.hint}")
    if status.project:
        project_mark = "ok" if status.project.state == "configured" else "warn"
        lines.append(
            f"{_MARKS[project_mark]}   this project ({status.project.path}): "
            + _describe_hook_file(status.project, "")
        )
    return lines


@dataclass
class SetupSummary:
    """Outcome of configuring AI hooks across one or more agents."""

    configured: int = 0
    failed: int = 0
    # The hook status read back from each configured agent's settings, in the
    # shape discovery reports it.
    agents: List[Dict[str, Any]] = field(default_factory=list)


def select_agents(only: Sequence[str], exclude: Sequence[str]) -> List[Agent]:
    """Pick which agents ``machine setup`` should configure.

    With no flags, returns every agent detected on this machine. ``only``
    restricts to an explicit list (configured even when not yet present, since
    the user named them). ``exclude`` drops agents from the detected set.
    """
    if only:
        return [AGENTS[name] for name in only]
    agents = [agent for agent in AGENTS.values() if agent.is_present()]
    if exclude:
        excluded = set(exclude)
        agents = [agent for agent in agents if agent.name not in excluded]
    return agents


def install_all_agent_hooks(
    only: Sequence[str] = (),
    exclude: Sequence[str] = (),
    force: bool = False,
) -> SetupSummary:
    """Install the ggshield AI hook for every selected agent (user/global scope).

    This is the engine behind ``ggshield machine setup``: one command that
    configures all detected AI coding assistants instead of one per agent.
    Per-agent results are printed by :func:`install_hooks`; the returned summary
    counts how many agents were configured and how many failed, and lists the hook
    status read back from each configured one.
    """
    agents = select_agents(only, exclude)
    if not agents and exclude and any(AGENTS[name].is_present() for name in exclude):
        click.echo(
            "No AI coding assistants to configure: every one detected on this "
            "machine is excluded by --exclude-agent."
        )
        return SetupSummary()
    if not agents:
        click.echo(
            "No AI coding assistants detected on this machine. "
            "Use --agent <assistant> to configure one explicitly "
            f"({', '.join(sorted(AGENTS))})."
        )
        return SetupSummary()

    click.echo(
        f"Configuring ggshield AI hooks for {len(agents)} "
        f"{pluralize('assistant', len(agents))}: "
        + ", ".join(agent.display_name for agent in agents)
    )

    summary = SetupSummary()
    for agent in agents:
        if install_hooks(name=agent.name, mode="global", force=force) != 0:
            summary.failed += 1
            continue
        summary.configured += 1
        try:
            installed, command = are_hooks_installed_globally(agent.name)
        except Exception as exc:  # the report is best effort, never a setup failure
            ui.display_warning(
                f"{agent.display_name}: could not read back the hook to report it: {exc}"
            )
            continue
        summary.agents.append(
            {"name": agent.name, "hooks_installed": installed, "hooks_command": command}
        )
    return summary


def _is_interactive() -> bool:
    """Whether setup is running with a user present at a terminal."""
    return sys.stdout.isatty()


def check_ai_hook_authentication(config: Config) -> None:
    """Verify the freshly configured AI hook will be able to authenticate.

    The hook runs as an agent-spawned, non-interactive process, where an auth
    failure would otherwise only show up as a warning on every tool call.
    Checking now also makes the OS credentials store ask for access (e.g. the
    macOS Keychain authorization prompt) while the user can still answer it.

    Skip this in non-interactive runs (CI, automated fleet/MDM provisioning):
    there is no one to answer a credential-store popup or read the result, and
    triggering the prompt there would be disruptive.
    """
    if not _is_interactive():
        return
    try:
        client = create_client_from_config(config)
        response = client.health_check()
        if not isinstance(response, HealthCheckResponse) or response.status_code != 200:
            raise UnexpectedError(str(getattr(response, "detail", response)))
    except Exception as exc:
        ui.display_warning(
            f"The hook is configured but ggshield cannot authenticate with "
            f"GitGuardian: {exc}\n"
            "The hook will NOT scan anything until this is fixed. Run "
            "'ggshield auth login' to authenticate, then 'ggshield api-status' "
            "to check."
        )
    else:
        click.echo(
            "ggshield can authenticate with GitGuardian. Run"
            " `ggshield machine doctor --verify <agent>` to prove an agent runs it."
        )
    _warm_hook_credential_store(config)


# An event the hook answers by reading its token and exiting, without a scan.
_WARM_UP_EVENT = json.dumps(
    {
        "hook_event_name": "UserPromptSubmit",
        "session_id": SETUP_WARM_UP_SESSION_ID,
        "transcript_path": "ggshield-machine-setup/claude-code.jsonl",
        "prompt": "ggshield setup: checking the AI hook can read its token.",
    }
)


def _warm_hook_credential_store(config: Config) -> None:
    """Have the hook binary itself read the token once, with the user present.

    Keychain ACLs are per code identity, and in the standalone bundle the hook is
    the Rust dispatcher, not the ``ggshield-py`` process running setup: the
    authentication check grants nothing to the binary that does the reading. Its
    own authorization dialog would first appear inside an agent-spawned hook,
    where the agent's timeout can kill the process before an answered "Always
    Allow" is recorded, so the dialog comes back on every turn.

    Only macOS grants per binary, and only the bundle runs the hook from another
    binary: everywhere else the token has already been read by the identity the
    hook will use.

    The hook allows a Keychain dialog only when ALLOW_KEYCHAIN_DIALOG_ENV_VAR is
    set. Agents do not set it, so the hook does not show a dialog there.
    """
    if sys.platform != "darwin" or not getattr(sys, "frozen", False):
        return
    executable = hook_executable()
    if executable == sys.executable:
        return
    try:
        # Away from the current repository, whose .env and config could choose
        # where the hook sends the token.
        with tempfile.TemporaryDirectory() as cwd:
            subprocess.run(
                [executable, "secret", "scan", "ai-hook"],
                input=_WARM_UP_EVENT,
                text=True,
                capture_output=True,
                cwd=cwd,
                env={
                    **os.environ,
                    ALLOW_KEYCHAIN_DIALOG_ENV_VAR: "1",
                    "GITGUARDIAN_DONT_LOAD_ENV": "1",
                    "GITGUARDIAN_INSTANCE": config.instance_name,
                },
                # Room to answer a Keychain dialog, and a bound so setup cannot
                # hang on one nobody answers.
                timeout=60,
                check=False,
            )
    except Exception:
        pass
