import contextlib
import sys
from dataclasses import replace
from typing import Any, ContextManager

import click

from ggshield import __version__
from ggshield.cmd.secret.scan.secret_scan_common_options import (
    add_secret_scan_common_options,
)
from ggshield.cmd.utils.context_obj import ContextObj
from ggshield.core import ui
from ggshield.core.client import create_client_from_config
from ggshield.core.config.token_store import (
    ALLOW_KEYCHAIN_DIALOG_ENV_VAR,
    keychain_prompts_disabled,
)
from ggshield.core.scan import ScanContext, ScanMode
from ggshield.utils.os import getenv_bool
from ggshield.verticals.ai.hooks import (
    AIHookScanner,
    UnrecognizedAgentError,
    build_agent_headers,
    cannot_scan_reason,
    emit_cannot_scan_response,
    is_setup_warm_up,
    resolve_ai_hook_failure_policy,
)
from ggshield.verticals.ai.probe import is_probing, report_step
from ggshield.verticals.ai.status import record_run
from ggshield.verticals.secret import SecretScanner


MAX_READ_SIZE = 1024 * 1024 * 10  # We restrict stdin read to 10MB


def _fail(ctx_obj: ContextObj) -> bool:
    policy = ctx_obj.config.user_config.secret.ai_hook_failure_policy
    return resolve_ai_hook_failure_policy(policy) == "block"


def _record_run(stdin_content: str, outcome: str, error: str = "") -> None:
    """Record a run the agent made: doctor's probe and setup's warm-up are not."""
    if is_probing() or is_setup_warm_up(stdin_content):
        return
    try:
        record_run(stdin_content, outcome, error)
    except Exception:  # noqa: BLE001 - the status must never change the hook's answer
        pass


def _keychain_dialogs() -> ContextManager[None]:
    """Allow a Keychain dialog only when a user can see it.

    Agents run the hook in the background, so Keychain reads fail instead of
    showing a dialog. Only the `machine setup` warm-up, which runs while the
    user is at the terminal, sets the variable that allows the dialog.
    """
    if getenv_bool(ALLOW_KEYCHAIN_DIALOG_ENV_VAR):
        return contextlib.nullcontext()
    return keychain_prompts_disabled()


# Kept visible in help (a user debugging the hook should be able to read it),
# but the help text makes clear it is invoked automatically by the installed
# hooks and is not meant to be run manually. The command string is persisted in
# each assistant's settings, so it must stay stable and never break.
@click.command()
@add_secret_scan_common_options()
@click.pass_context
def ai_hook_cmd(
    ctx: click.Context,
    **kwargs: Any,
) -> int:
    """
    Scan AI tool interactions for secrets.

    This command is invoked automatically by the ggshield AI hooks installed in
    your coding assistant; it is not meant to be run manually. It reads a hook
    event from stdin as JSON, processes it, and outputs a JSON response to
    stdout that blocks the action if secrets are detected.

    To install the hook for your AI coding assistants, run `ggshield machine
    setup`.
    """
    ctx_obj = ContextObj.get(ctx)

    # Read input from stdin
    stdin_content = sys.stdin.read(MAX_READ_SIZE).strip()
    report_step("started", implementation="python", version=__version__)

    try:
        config = ctx_obj.config
        with _keychain_dialogs():
            ctx_obj.client = create_client_from_config(config)
        if is_probing():
            report_step("token", source=config.get_api_key_and_source()[1].value)
        # Reading the token was the whole point: no agent ran this, nothing to scan.
        if is_setup_warm_up(stdin_content):
            return 0
        scanner = SecretScanner(
            client=ctx_obj.client,
            cache=ctx_obj.cache,
            scan_context=ScanContext(
                scan_mode=ScanMode.AI_HOOK,
                command_path=ctx.command_path,
                extra_headers=build_agent_headers(stdin_content),
                endpoint_registration=config.user_config.endpoint_registration,
            ),
            # The hook always scans and never creates incidents: source_uuid
            # would route it to scan_and_create_incidents, which cannot request
            # `all_secrets`. Other commands keep it.
            secret_config=replace(config.user_config.secret, source_uuid=None),
        )
        hook_scanner = AIHookScanner(scanner, ctx_obj.exclusion_regexes)
        exit_code = hook_scanner.scan(stdin_content)
        _record_run(stdin_content, hook_scanner.outcome)
        report_step("scanned")
        return exit_code
    except UnrecognizedAgentError as e:
        report_step("failed", error=str(e))
        return emit_cannot_scan_response(stdin_content, e, _fail(ctx_obj))
    except ValueError as e:
        report_step("failed", error=str(e.args[0]))
        _record_run(stdin_content, "failed", str(e.args[0]))
        ui.display_error(str(e.args[0]))
        return 1
    except Exception as e:
        report_step("failed", error=str(e))
        _record_run(stdin_content, "failed", cannot_scan_reason(e))
        # Auth, network or any unexpected failure: the event was not scanned.
        return emit_cannot_scan_response(stdin_content, e, _fail(ctx_obj))
