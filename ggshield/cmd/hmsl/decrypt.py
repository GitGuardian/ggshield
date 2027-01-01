import json
from typing import Any, Dict, Iterator, TextIO, cast

import click

from ggshield.cmd.hmsl.hmsl_common_options import input_arg
from ggshield.cmd.utils.common_decorators import exception_wrapper
from ggshield.cmd.utils.common_options import (
    add_common_options,
    json_option,
    text_json_format_option,
)
from ggshield.cmd.utils.context_obj import ContextObj
from ggshield.core.errors import ParseError
from ggshield.verticals.hmsl import Match, Secret
from ggshield.verticals.hmsl.crypto import DecryptionError, make_hint
from ggshield.verticals.hmsl.output import show_results


@click.command()
@click.pass_context
@add_common_options()
@click.option(
    "--mapping",
    "-m",
    "mapping_file",
    type=click.File("r"),
    default="mapping.txt",
    show_default=True,
    help="File containing the hashes and their names.",
)
@text_json_format_option
@json_option
@input_arg
@exception_wrapper
def decrypt_cmd(ctx: click.Context, path: str, mapping_file: TextIO, **_: Any) -> int:
    """
    Decrypt `query`'s output and show secrets information.
    """
    ctx_obj = ContextObj.get(ctx)

    # Opens the file or stdin
    input = cast(TextIO, click.open_file(path, "r"))
    mapping: Dict[str, str] = load_mapping(mapping_file)

    # Decrypt the secrets thanks to the hashes contained in mapping
    try:
        secrets = decrypt(input, mapping)
        # Display the secrets
        show_results(secrets, mapping, ctx_obj.use_json)
    except (json.JSONDecodeError, TypeError):
        raise ParseError("Invalid format in input file.")

    return 0


# Helper methods


_HASH_LENGTH = 64


def load_mapping(mapping_file: TextIO) -> Dict[str, str]:
    """
    Load the mapping from the file.
    """
    mapping: Dict[str, str] = {}
    for line_number, line in enumerate(mapping_file, start=1):
        line = line.strip()
        if line == "":
            # Skip empty lines
            continue
        hash, _, name = line.partition(":")
        # The hash must be hex: make_hint() calls bytes.fromhex() on it
        if len(hash) != _HASH_LENGTH or not _is_hex(hash):
            raise ParseError(
                f"Invalid line {line_number} in mapping file {mapping_file.name}:"
                " expected `<hash>:<name>`."
            )
        mapping[hash] = name
    return mapping


def _is_hex(text: str) -> bool:
    try:
        bytes.fromhex(text)
    except ValueError:
        return False
    return True


def decrypt(input: TextIO, mapping: Dict[str, str]) -> Iterator[Secret]:
    """
    Decrypt the secrets thanks to the hashes contained in mapping.
    """
    hashes = set(mapping.keys())
    hints = {make_hint(hash): hash for hash in hashes}
    for line_number, line in enumerate(input, start=1):
        line = line.strip()
        if line == "":
            # Skip empty lines
            continue
        data = json.loads(line)
        if not isinstance(data, dict):
            raise ParseError("Invalid format in input file.")
        if data.keys() == {"hint", "payload"}:
            match = Match(**json.loads(line))
            if match.hint in hints:
                try:
                    secret = match.decrypt(hints[match.hint])
                except (ValueError, KeyError, DecryptionError):
                    raise ParseError(
                        f"Invalid payload on line {line_number} of input file."
                    )
                yield secret
        else:
            yield Secret(**data)
