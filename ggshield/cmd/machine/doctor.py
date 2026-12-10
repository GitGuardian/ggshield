import time
from dataclasses import dataclass, field
from importlib import import_module
from typing import Any, List, Optional, Tuple

import click
from pygitguardian.models import APITokensResponse, HealthCheckResponse

from ggshield.cmd.install import (
    get_global_hook_dir_path,
    get_shadowing_hooks_path,
    get_system_hook_dir_path,
    hook_invokes_ggshield,
    hook_is_outdated,
)
from ggshield.cmd.utils.common_decorators import GitUsage, uses_git
from ggshield.cmd.utils.common_options import add_common_options
from ggshield.cmd.utils.context_obj import ContextObj
from ggshield.core.client import create_client_from_config, safe_api_tokens
from ggshield.core.errors import GIT_INSTALL_HINT
from ggshield.core.plugin.hooks import load_plugin_registry
from ggshield.utils.git_shell import git_unavailable_reason
from ggshield.utils.os import is_root, run_as_user
from ggshield.verticals.ai.agents import AGENTS
from ggshield.verticals.ai.installation import ai_hook_posture, format_hook_status
from ggshield.verticals.ai.probe import run_probe
from ggshield.verticals.ai.status import describe, read_status
from ggshield.verticals.ai.verify import DEFAULT_TIMEOUT_SECONDS, run_verify
from ggshield.verticals.honeytoken.targets import resolve_targets


PLUGIN_NAME = "machine_scan"
# The native scanner module shipped in the machine_scan plugin wheel. Importing it
# loads the compiled (Rust) extension, which is what we want to prove.
_PLUGIN_NATIVE_MODULE = "satori_python"
_GIT_HOOK_TYPES = ("pre-commit", "pre-push")

# Scopes the configured protections need.
_SCAN_SCOPE = "scan"  # the AI and git hooks run `ggshield secret scan`
_HONEYTOKEN_SCOPE = "honeytokens:write"  # plant honeytokens (Manager role on a PAT)
_ENDPOINT_SCOPE = "endpoints:send"  # the machine_scan plugin uploads endpoint data
_AI_DISCOVER_SCOPE = "ai-discover:send"  # `ai discover` uploads AI agent discovery


@dataclass
class Check:
    """One readiness check and its outcome.

    ``fix`` is the remediation shown when the check fails — it must be specific to
    the check (hooks are fixed by `machine setup`, but scopes are fixed by getting a
    token with the right scopes, not by re-running setup).

    ``ok`` is None for a check that could not run on this machine, such as the git
    hooks when git is not installed (see `skip`). It is reported with its ``fix`` but
    never counts as a failure.

    ``lines`` are printed under the check, one per item it covers.
    """

    name: str
    ok: Optional[bool]
    detail: str = ""
    fix: str = ""
    lines: List[str] = field(default_factory=list)

    @classmethod
    def skip(cls, name: str, reason: str, fix: str) -> "Check":
        return cls(name, None, f"skipped: {reason}", fix)

    @property
    def failed(self) -> bool:
        return self.ok is False

    @property
    def skipped(self) -> bool:
        return self.ok is None


@uses_git(
    GitUsage.OPTIONAL,
    note="Without it the git hook checks are reported as skipped and do not affect "
    "the exit code.",
)
@click.command(name="doctor")
@click.option(
    "--verify",
    "verify_agent",
    type=click.Choice(sorted(AGENTS)),
    help="Instead of the checks, wait for this agent's ggshield hook to scan a"
    " one-time code you send in your usual session. Exits 0 only once it has.",
)
@click.option(
    "--probe",
    "probe_agent",
    type=click.Choice(sorted(AGENTS)),
    help="Instead of the checks, run this agent's installed ggshield hook once on a"
    " test event and report each step: started, token read, API reached, scanned."
    " The agent is not needed.",
)
@click.option(
    "--timeout",
    type=click.IntRange(min=1),
    default=DEFAULT_TIMEOUT_SECONDS,
    show_default=True,
    help="Seconds --verify waits for the hook.",
)
@add_common_options()
@click.pass_context
def doctor_cmd(
    ctx: click.Context,
    verify_agent: Optional[str],
    probe_agent: Optional[str],
    timeout: int,
    **kwargs: Any,
) -> int:
    """
    Check that this machine's ggshield protections are correctly set up.

    Verifies the AI hooks are configured for every expected event of each
    detected assistant (in the user's settings and the current project; as root,
    in each user's home), that the git hooks are installed, that no higher-precedence
    `core.hooksPath` override (e.g. Husky or lefthook) shadows ggshield's git hook
    in the current context, that the GitGuardian token is reachable and carries the
    scopes the configured protections need (including `honeytokens:write`, which
    needs the honeytoken product and, on a personal access token, the Manager role,
    and `ai-discover:send`, available on every plan), and, when the `machine_scan`
    plugin is installed, that the token has the endpoint scope (Growth or Enterprise
    plans, or a trial) and the native scanner loads.

    The checks are read-only: they never install, scan, or change anything
    (`--probe` sends one test scan). Each failed
    check prints how to fix it (hooks via `ggshield machine setup` — except a
    shadowing `core.hooksPath`, which git precedence means must be integrated into
    that hook manager or unset; scopes via a token that carries them; the plugin via
    `ggshield plugin install`). Exits non-zero if any check fails, so it can gate an
    MDM rollout.
    """
    if verify_agent and probe_agent:
        raise click.UsageError("Use --verify or --probe, not both.")
    if verify_agent:
        return run_verify(verify_agent, timeout)
    if probe_agent:
        return run_probe(probe_agent)
    config = ContextObj.get(ctx).config

    scopes, auth_check = _check_auth_and_scopes(config)
    plugin_installed = _is_plugin_installed()

    checks: List[Check] = [auth_check]
    checks.append(_check_ai_hooks())
    checks.append(_check_ai_hook_activity())
    checks.append(_check_git_hooks())
    checks.append(_check_git_hooks_precedence())
    checks.extend(_check_scopes(scopes, plugin_installed))
    if plugin_installed:
        checks.append(_check_plugin_native())

    _render(checks)
    return 1 if any(check.failed for check in checks) else 0


def _check_auth_and_scopes(config: Any) -> "tuple[Optional[List[str]], Check]":
    """Verify the token reaches GitGuardian and read its scopes (one set of calls)."""
    login = "authenticate with `ggshield auth login`"
    try:
        client = create_client_from_config(config)
        health = client.health_check()
    except (
        Exception
    ) as exc:  # noqa: BLE001 - report any auth/network failure as a check
        return None, Check("Authentication", False, str(exc), fix=login)

    if not isinstance(health, HealthCheckResponse) or health.status_code != 200:
        detail = getattr(health, "detail", "unhealthy")
        return None, Check("Authentication", False, str(detail), fix=login)

    scopes: Optional[List[str]] = None
    token = safe_api_tokens(client)
    if isinstance(token, APITokensResponse):
        scopes = token.scopes
    return scopes, Check("Authentication", True, "token reaches GitGuardian")


# A file check proves the agent's settings hold the hook, not that the agent runs it.
_AI_HOOKS_DETAIL = "configured = in the agent's settings"
_VERIFY_HINT = (
    "run `ggshield machine doctor --verify <agent>` to prove an agent runs it"
)


def _check_ai_hooks() -> Check:
    if is_root():
        return _check_ai_hooks_for_each_user()
    statuses = ai_hook_posture()
    if not statuses:
        return Check("AI hooks", True, "no AI coding assistants detected")
    return Check(
        "AI hooks",
        all(status.ok for status in statuses),
        f"{_AI_HOOKS_DETAIL}; {_VERIFY_HINT}",
        lines=[line for status in statuses for line in format_hook_status(status)],
    )


def _check_ai_hooks_for_each_user() -> Check:
    """As root, check every user's home, where `machine setup` puts the AI hook.

    Each user's files are read as that user, so a symlink they planted cannot make
    root read something they could not. Root's current directory is no project of
    theirs, so only their user settings are checked.
    """

    def posture() -> List[Tuple[bool, List[str]]]:
        return [
            (status.ok, format_hook_status(status, fix=""))
            for status in ai_hook_posture(project=False)
        ]

    try:
        targets = resolve_targets(None, None)
    except Exception as exc:  # e.g. an unreadable passwd database
        return Check("AI hooks", False, f"could not list the users: {exc}")

    ok = True
    lines: List[str] = []
    for target in targets:
        try:
            statuses = run_as_user(target.uid, target.home, posture)
        except Exception as exc:  # one user must not hide the others
            ok = False
            lines.append(f"{target.username}: could not check ({exc})")
            continue
        if statuses:
            lines.append(f"{target.username}:")
        for status_ok, status_lines in statuses:
            ok = ok and status_ok
            lines.extend(f"  {line}" for line in status_lines)

    if not lines:
        return Check("AI hooks", True, "no AI coding assistants detected")
    return Check(
        "AI hooks",
        ok,
        _AI_HOOKS_DETAIL,
        fix="" if ok else "run `ggshield machine setup` as root",
        lines=lines,
    )


def _hook_activity() -> List[Tuple[bool, str]]:
    now = int(time.time())
    return [
        (ok, f"{agent.display_name}: {text}")
        for agent in AGENTS.values()
        if agent.is_present()
        for ok, text in [describe(read_status(agent.name), now)]
    ]


def _check_ai_hook_activity() -> Check:
    """What each detected assistant's hook last did, as this machine recorded it.

    Offline machines and failed scans never reach GitGuardian, so only this file
    can tell a hook that runs but does not scan. As root, each user's is read as
    that user, as in `_check_ai_hooks_for_each_user`.
    """
    name = "AI hook activity"
    if not is_root():
        activity = _hook_activity()
    else:
        try:
            targets = resolve_targets(None, None)
        except Exception as exc:  # e.g. an unreadable passwd database
            return Check(name, False, f"could not list the users: {exc}")
        activity = []
        for target in targets:
            try:
                rows = run_as_user(target.uid, target.home, _hook_activity)
            except Exception as exc:  # one user must not hide the others
                activity.append((False, f"{target.username}: could not check ({exc})"))
                continue
            activity.extend((ok, f"{target.username}: {line}") for ok, line in rows)
    if not activity:
        return Check(name, True, "no AI coding assistants detected")
    return Check(
        name,
        all(ok for ok, _ in activity),
        "what each hook last did on this machine",
        fix="run `ggshield machine doctor --probe <agent>` to see where it stops;"
        " the row updates on the agent's next run",
        lines=[line for _, line in activity],
    )


def _check_git_hooks() -> Check:
    """The hooks are OK if the hooks directory git actually uses holds a pre-commit
    and a pre-push wired to ggshield, both on the current template.

    Only a configured ``core.hooksPath`` counts. Git runs exactly one hooks directory
    and global out-ranks system, so a hook in the other scope -- or a leftover file in
    the directory ggshield *would* install into, when nothing points git at it -- is
    dead config and says nothing about the machine.
    """
    if reason := git_unavailable_reason():
        return Check.skip("Git hooks", reason, GIT_INSTALL_HINT)
    hook_dir = get_global_hook_dir_path() or get_system_hook_dir_path()
    if hook_dir is None:
        return Check(
            "Git hooks",
            False,
            "no core.hooksPath is configured, so git runs each repository's own hooks",
            fix="run `ggshield machine setup` (use `--system` / run as root for all users)",
        )
    missing, outdated = [], []
    for hook_type in _GIT_HOOK_TYPES:
        hook_path = hook_dir / hook_type
        if not hook_invokes_ggshield(hook_path):
            missing.append(hook_type)
        elif hook_is_outdated(hook_path):
            outdated.append(hook_type)
    if missing:
        return Check(
            "Git hooks",
            False,
            f"not configured in {hook_dir}: {', '.join(missing)}",
            fix="run `ggshield machine setup` (use `--system` / run as root for all users)",
        )
    if outdated:
        return Check(
            "Git hooks",
            False,
            f"generated by an older ggshield: {', '.join(outdated)}",
            fix="run `ggshield machine setup` to repair them in place",
        )
    return Check("Git hooks", True, f"pre-commit and pre-push configured in {hook_dir}")


def _check_git_hooks_precedence() -> Check:
    """Catch a `core.hooksPath` override that shadows ggshield's hook.

    Git uses only the most-specific `core.hooksPath`, so a repo-local or user-global
    one (e.g. Husky) silently bypasses ggshield's system/global hook — installed but
    never run. This is per-context: run in a repo to check that repo. Note this is the
    one thing `machine setup` cannot fix (git precedence); the hook must be integrated
    into the other tool, or the override unset.
    """
    if reason := git_unavailable_reason():
        return Check.skip("Git hook precedence", reason, GIT_INSTALL_HINT)
    shadow = get_shadowing_hooks_path()
    if shadow is None:
        return Check(
            "Git hook precedence", True, "no core.hooksPath override shadows ggshield"
        )
    return Check(
        "Git hook precedence",
        False,
        f"core.hooksPath points to {shadow} (e.g. Husky/lefthook) — git uses it "
        "instead, so ggshield's hook will NOT run in this context",
        fix="integrate ggshield into that hook manager, or unset the overriding "
        "core.hooksPath; commits are still scanned server-side by GitGuardian",
    )


def _check_scopes(scopes: Optional[List[str]], plugin_installed: bool) -> List[Check]:
    if scopes is None:
        return [
            Check(
                "Token scopes",
                False,
                "could not read the token's scopes",
                fix="check the token is valid (`ggshield api-status`)",
            )
        ]

    # Scopes are a property of the token, not of `machine setup`: fixing them means
    # using a token that carries them (re-auth or a service-account token), not
    # re-running setup. The server grants some scopes only to some plans or roles.
    # `auth login` keeps a still-valid token, hence the logout first.
    def _scope_fix(scope: str, *, account: str = "", login_args: str = "") -> str:
        return (
            f"use a token{account} that has the `{scope}` scope (run "
            f"`ggshield auth logout` then `ggshield auth login{login_args}`, "
            f"or create a service-account token)"
        )

    checks = [
        Check(
            f"Scope `{_SCAN_SCOPE}`",
            _SCAN_SCOPE in scopes,
            "required by the AI and git hooks",
            fix=_scope_fix(_SCAN_SCOPE),
        ),
        Check(
            f"Scope `{_HONEYTOKEN_SCOPE}`",
            _HONEYTOKEN_SCOPE in scopes,
            "honeytoken protection: needs the honeytoken product, and the Manager "
            "role for a personal access token",
            fix="on a workspace with the honeytoken product, as a Manager: "
            + _scope_fix(
                _HONEYTOKEN_SCOPE, login_args=f" --scopes {_HONEYTOKEN_SCOPE}"
            ),
        ),
        Check(
            f"Scope `{_AI_DISCOVER_SCOPE}`",
            _AI_DISCOVER_SCOPE in scopes,
            "AI agent discovery upload: available on every plan",
            fix=_scope_fix(_AI_DISCOVER_SCOPE),
        ),
    ]
    if plugin_installed:
        checks.append(
            Check(
                f"Scope `{_ENDPOINT_SCOPE}`",
                _ENDPOINT_SCOPE in scopes,
                "machine_scan plugin: Growth or Enterprise plans, or a trial",
                fix=_scope_fix(
                    _ENDPOINT_SCOPE,
                    account=" from a Growth or Enterprise workspace (or a trial)",
                ),
            )
        )
    return checks


def _is_plugin_installed() -> bool:
    registry = load_plugin_registry()
    return registry is not None and registry.get_plugin(PLUGIN_NAME) is not None


def _check_plugin_native() -> Check:
    """Prove the plugin's native scanner loads on this machine (signed, arch-specific
    wheel + compiled extension), without running a scan."""
    registry = load_plugin_registry()
    plugin = registry.get_plugin(PLUGIN_NAME) if registry else None
    version = ""
    if plugin is not None:
        try:
            version = f" v{plugin.metadata.version}"
        except Exception:  # noqa: BLE001 - version is cosmetic
            version = ""
    try:
        native = import_module(_PLUGIN_NATIVE_MODULE)
        native.Scanner(use_embedded=True)
    except (
        Exception
    ) as exc:  # noqa: BLE001 - any load failure means the plugin is unusable
        return Check(
            "Plugin (machine_scan)",
            False,
            f"installed{version} but the native scanner failed to load: {exc}",
            fix="reinstall it with `ggshield plugin install machine_scan`",
        )
    return Check("Plugin (machine_scan)", True, f"native scanner loads{version}")


def _render(checks: List[Check]) -> None:
    for check in checks:
        if check.skipped:
            mark = click.style("-", fg="yellow")
        elif check.ok:
            mark = click.style("✓", fg="green")
        else:
            mark = click.style("✗", fg="red")
        detail = f" — {check.detail}" if check.detail else ""
        click.echo(f"  {mark} {check.name}{detail}")
        for line in check.lines:
            click.echo(f"      {line}")
        if (check.failed or check.skipped) and check.fix:
            click.echo(f"      {click.style('↳ fix:', fg='yellow')} {check.fix}")
    failed = [check for check in checks if check.failed]
    skipped = [check.name for check in checks if check.skipped]
    click.echo()
    if failed:
        click.echo(
            click.style(
                f"{len(failed)} check(s) failed — see the suggested fixes above.",
                fg="red",
                bold=True,
            )
        )
    elif skipped:
        click.echo(
            click.style(
                "This machine is correctly set up, except for the skipped checks: "
                f"{', '.join(skipped)}.",
                fg="yellow",
                bold=True,
            )
        )
    else:
        click.echo(
            click.style("This machine is correctly set up.", fg="green", bold=True)
        )
