#!/usr/bin/python3
import logging
import multiprocessing
import os
import stat
import sys
from io import TextIOWrapper
from pathlib import Path
from typing import Any, List, Optional

import click
from dotenv import dotenv_values

from ggshield import __version__
from ggshield.cmd.utils.common_options import add_common_options
from ggshield.cmd.utils.context_obj import ContextObj
from ggshield.cmd.utils.debug import setup_debug_mode
from ggshield.cmd.utils.lazy_group import PluginAwareLazyGroup
from ggshield.core import check_updates, ui
from ggshield.core.cache import Cache
from ggshield.core.config import Config
from ggshield.core.config.utils import find_global_config_path
from ggshield.core.env_utils import (
    TRACKED_ENV_VARS,
    find_repository_dot_env,
    load_dot_env,
)
from ggshield.core.os_truststore import setup_truststore
from ggshield.core.ui import ensure_level, log_utils
from ggshield.utils.click import RealPath
from ggshield.utils.os import getenv_bool


logger = logging.getLogger(__name__)


# Imported only when Click resolves the name (see cmd/utils/lazy_group.py).
# Every entry is checked by tests/unit/cmd/test_lazy_commands.py.
_LAZY_COMMANDS = {
    "ai": "ggshield.cmd.ai:ai_group",
    "auth": "ggshield.cmd.auth:auth_group",
    "config": "ggshield.cmd.config:config_group",
    "plugin": "ggshield.cmd.plugin:plugin_group",
    "secret": "ggshield.cmd.secret:secret_group",
    "install": "ggshield.cmd.install:install_cmd",
    "machine": "ggshield.cmd.machine:machine_group",
    "quota": "ggshield.cmd.quota:quota_cmd",
    "api-status": "ggshield.cmd.status:status_cmd",
    "honeytoken": "ggshield.cmd.honeytoken:honeytoken_group",
    "hmsl": "ggshield.cmd.hmsl:hmsl_group",
}


@click.group(
    cls=PluginAwareLazyGroup,
    lazy_commands=_LAZY_COMMANDS,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.option(
    "-c",
    "--config-path",
    type=RealPath(exists=True, resolve_path=True, file_okay=True, dir_okay=False),
    is_eager=True,
    help="Set a custom config file. Ignores local and global config files.",
)
@click.option(
    "--instance",
    required=False,
    type=str,
    help="URL of the GitGuardian instance to use.",
    metavar="URL",
)
@add_common_options()
@click.version_option(version=__version__)
@click.pass_context
def cli(
    ctx: click.Context,
    *,
    allow_self_signed: Optional[bool],
    insecure: Optional[bool],
    check_for_updates: Optional[bool],
    config_path: Optional[Path],
    instance: Optional[str],
    **kwargs: Any,
) -> None:
    # A cloned repository must not choose where machine commands send the machine's data.
    machine_command = ctx.invoked_subcommand == "machine"
    # Load .env before Config so the config sees the variables it sets.
    dotenv_vars = load_dot_env(search=not machine_command)

    # Create ContextObj, load config
    ctx.obj = ctx_obj = ContextObj()
    ctx_obj.cache = Cache()
    ctx_obj.config = Config(config_path, trust_local_config=not machine_command)
    ctx_obj.config._dotenv_vars = dotenv_vars
    user_config = ctx_obj.config.user_config
    if machine_command:
        _warn_about_repository_settings(ctx_obj.config)

    # If the config wants a higher UI level, set it now
    if user_config.debug and ui.get_level() < ui.Level.DEBUG:
        setup_debug_mode()
    elif user_config.verbose and ui.get_level() < ui.Level.VERBOSE:
        ensure_level(ui.Level.VERBOSE)

    # Update SSL verification settings in the config
    # TODO: this should be reworked: if a command which writes the config is called with
    # --insecure, the config will contain `insecure: true`.
    if insecure or allow_self_signed:
        user_config.insecure = True

    # Apply instance from command line
    if instance:
        ctx_obj.config.cmdline_instance_name = instance

    if check_for_updates is not None:
        ctx_obj.check_for_updates = check_for_updates

    # Deliberately no plugin loading here: ContextObj.plugin_registry and
    # PluginAwareLazyGroup each load on demand.

    _set_color(ctx)


def _warn_about_repository_settings(config: Config) -> None:
    """Tell the user which repository settings a machine command did not use."""
    if not getenv_bool("GITGUARDIAN_DONT_LOAD_ENV") and not os.getenv(
        "GITGUARDIAN_DOTENV_PATH"
    ):
        dot_env = find_repository_dot_env()
        names = (
            sorted(dotenv_values(dot_env).keys() & TRACKED_ENV_VARS) if dot_env else []
        )
        if names:
            ui.display_warning(
                f"Machine commands do not load {dot_env}, which sets "
                f"{', '.join(names)}. To use these values, set them in your environment."
            )
    if ignored := config.user_config.ignored_local_keys:
        options = " or ".join(f"--{key}" for key in ignored)
        ui.display_warning(
            f"Machine commands do not use the {' and '.join(ignored)} values of "
            f"{config.config_path}. Set these values in "
            f"{find_global_config_path(to_write=True)}, or use {options}."
        )


def _stdout_is_regular_file() -> bool:
    """Return True if stdout is redirected to a regular file.

    CI systems capture output through a pipe, which they render with colors,
    while a regular file is read back as plain text, where ANSI codes only
    get in the way.
    """
    try:
        return stat.S_ISREG(os.fstat(sys.stdout.fileno()).st_mode)
    except (OSError, ValueError, AttributeError):
        return False


def _set_color(ctx: click.Context):
    """
    Helper function to override the default click default output color setting.
        If NO_COLOR is set, we disable color output (see https://no-color.org/).
    If we are in a CI environment, certain variables are set, and we enable colors for
    the logs, unless the output is redirected to a file.
    """
    ci_env_vars = [
        "CI",  # Often set to indicate a generic CI environment
        "GITLAB_CI",
        "GITHUB_ACTIONS",
        "TRAVIS",
        "JENKINS_HOME",
        "JENKINS_URL",
        "CIRCLECI",
        "BITBUCKET_COMMIT",
        "DRONE",
        "BUILD_BUILDID",  # Azure Pipelines
    ]

    if "NO_COLOR" in os.environ:
        ctx.color = False
    elif any(os.getenv(env) for env in ci_env_vars):
        ctx.color = not _stdout_is_regular_file()


def _display_deprecation_message(cfg: Config) -> None:
    for message in cfg.user_config.deprecation_messages:
        ui.display_warning(message)


def _check_for_updates(check_for_updates: bool) -> None:
    # Check for PYTEST_CURRENT_TEST to ensure update check does not happen when running
    # tests: we don't want it to happen because on the CI the unit test-suite is run
    # with --disable-socket, which causes failure on any network access.
    if check_for_updates and "PYTEST_CURRENT_TEST" not in os.environ:
        latest_version = check_updates.check_for_updates()
        if latest_version:
            ui.display_warning(
                f"A new version of ggshield (v{latest_version}) has been released "
                f"(https://github.com/GitGuardian/ggshield)."
            )


@cli.result_callback()
@click.pass_context
def before_exit(ctx: click.Context, exit_code: int, *args: Any, **kwargs: Any) -> None:
    """
    This function is launched as a final callback once subcommands have run.
    It executes some final functions and then terminates.
    The argument exit_code is the result of the previously executed click command.
    """
    ctx_obj = ContextObj.get(ctx)
    _display_deprecation_message(ctx_obj.config)
    _check_for_updates(ctx_obj.should_check_for_updates)
    sys.exit(exit_code)


def force_utf8_output():
    """
    Force stdout and stderr to always be UTF-8. This is not the case on Windows
    when stdout or stderr is not the console. Doing this fixes integration with
    Visual Studio (see #170).
    """
    for out in sys.stdout, sys.stderr:
        # pyright is not sure sys.stdout and stderr are TextIOWrapper, so it complains when
        # calling `reconfigure()` on them, unless this check is there.
        assert isinstance(out, TextIOWrapper)
        out.reconfigure(encoding="utf-8")


def main(args: Optional[List[str]] = None) -> Any:
    """
    Wrapper around cli.main() to handle the GITGUARDIAN_CRASH_LOG variable.

    `args` is only used by unit-tests.
    """
    log_utils.disable_logs()

    # Required by pyinstaller when forking.
    # See https://pyinstaller.org/en/latest/common-issues-and-pitfalls.html#multi-processing
    multiprocessing.freeze_support()

    if not os.getenv("GG_PLAINTEXT_OUTPUT", False) and sys.stderr.isatty():
        # Local import: rich is only needed for an interactive terminal, not for
        # hooks and CI runs, whose output is piped.
        from ggshield.core.ui.rich import RichGGShieldUI

        ui.set_ui(RichGGShieldUI())

    force_utf8_output()
    setup_truststore()

    show_crash_log = getenv_bool("GITGUARDIAN_CRASH_LOG")
    return cli.main(args, prog_name="ggshield", standalone_mode=not show_crash_log)


if __name__ == "__main__":
    sys.exit(main())
