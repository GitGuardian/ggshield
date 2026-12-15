from typing import Any

import click

from ggshield.cmd.utils.common_options import add_common_options, instance_option
from ggshield.core.errors import UnexpectedError


@click.command(name="renew")
@instance_option
@add_common_options()
def renew_cmd(**kwargs: Any) -> int:
    """
    Renew the machine access token of this machine.

    Run this command as root or as an administrator, for example each day from a
    device management tool. It replaces the machine access token with a new one
    that has the same scopes and the longest lifetime that the workspace allows.
    The previous token stops working five minutes after the renewal.

    The command exits with 7 when the machine holds no usable machine access
    token: run `ggshield machine enroll` then. It exits with 5 when machine access
    tokens are not available on the workspace, and with 6 when GitGuardian
    refuses to renew the token, for example because the machine is blocked.
    """
    raise UnexpectedError(
        "`ggshield machine renew` is not available in this installation: "
        "it needs the native ggshield executable."
    )
