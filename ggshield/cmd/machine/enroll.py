from typing import Any

import click

from ggshield.cmd.utils.common_options import add_common_options, instance_option
from ggshield.core.errors import UnexpectedError


@click.command(name="enroll")
@instance_option
@add_common_options()
def enroll_cmd(**kwargs: Any) -> int:
    """
    Enroll this machine and store its machine access token.

    Run this command as root or as an administrator, for example from a device
    management tool. It reads the enrollment token, a service account token with
    the `endpoints:enroll` scope, from the `GITGUARDIAN_ENROLLMENT_TOKEN`
    environment variable. The machine access token is then used by every user
    of the machine.

    The command does nothing when the machine is already enrolled. It exits with
    5 when machine access tokens are not available on the workspace, and with 6
    when GitGuardian refuses to enroll the machine.
    """
    raise UnexpectedError(
        "`ggshield machine enroll` is not available in this installation: "
        "it needs the native ggshield executable."
    )
