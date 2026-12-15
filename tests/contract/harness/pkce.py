"""PKCE values of an OAuth login (RFC 7636), random on every run.

The command prints an authorize URL holding `code_challenge`, then sends the
matching `code_verifier` in the body of its token request. Neither can be
recorded: the mock replaces the verifier with {{code_verifier}} before matching
the request, and the printed challenge is shown as {{code_challenge}}. What is
checked instead is that the two belong together, and that both have the format
the RFC requires.
"""

from __future__ import annotations

import hashlib
import re
from base64 import urlsafe_b64encode
from typing import List, Optional, Set, Tuple

from .api_calls import form_fields


VERIFIER_PLACEHOLDER = "{{code_verifier}}"
CHALLENGE_PLACEHOLDER = "{{code_challenge}}"

# A challenge as printed in a URL: the S256 method gives 43 base64url characters,
# but any other length is captured too, so that it is reported, not ignored.
_PRINTED_CHALLENGE = re.compile(r"(?<=[?&]code_challenge=)[A-Za-z0-9_%-]+")
_CHALLENGE_FORMAT = re.compile(r"[A-Za-z0-9_-]{43}")
_VERIFIER_FORMAT = re.compile(r"[A-Za-z0-9._~-]{43,128}")


def collapse_verifier(body: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """(body with its code_verifier replaced by the placeholder, the verifier),
    or (body, None) when it is not a form holding one."""
    if not body:
        return body, None
    fields = form_fields(body)
    verifiers = [value for name, value in fields or [] if name == "code_verifier"]
    if len(verifiers) != 1 or not verifiers[0]:
        return body, None
    # Replaced in the raw body: the verifier only holds characters that need no
    # URL encoding (checked in check())
    pattern = r"(?<![^&])code_verifier=[^&]*"
    return re.sub(pattern, "code_verifier=" + VERIFIER_PLACEHOLDER, body), verifiers[0]


def challenge_of(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii", "replace")).digest()
    return urlsafe_b64encode(digest).decode().rstrip("=")


def printed_challenges(output: str) -> List[str]:
    return _PRINTED_CHALLENGE.findall(output)


# Verifiers sent in this pytest session (per xdist worker): a verifier must be
# random, so one sent twice means a constant, or a generator with a fixed seed
_SEEN_VERIFIERS: Set[str] = set()


def check(verifiers: List[str], output: str) -> List[str]:
    """Errors for printed challenges and sent verifiers that break RFC 7636,
    that do not belong together, or that are not random."""
    errors = []
    challenges = printed_challenges(output)
    for challenge in sorted(set(challenges)):
        if not _CHALLENGE_FORMAT.fullmatch(challenge):
            errors.append(
                f"code_challenge {challenge!r} printed by the command is not the"
                " 43 base64url characters of an S256 challenge"
            )
    for verifier in verifiers:
        if not _VERIFIER_FORMAT.fullmatch(verifier):
            errors.append(
                f"code_verifier {verifier!r} sent by the command must be 43 to 128"
                " characters among A-Z a-z 0-9 - . _ ~"
            )
        elif challenge_of(verifier) not in challenges:
            errors.append(
                f"code_verifier sent by the command does not match the"
                f" code_challenge it printed: expected {challenge_of(verifier)!r}"
                f" in the authorize URL, found {challenges or 'none'}"
            )
        elif verifier in _SEEN_VERIFIERS or len(set(verifier)) < 8:
            errors.append(
                f"code_verifier {verifier!r} is not random: it was already sent by"
                " an earlier login, or has too few distinct characters"
            )
        _SEEN_VERIFIERS.add(verifier)
    return errors


def collapse_challenges(text: str) -> str:
    return _PRINTED_CHALLENGE.sub(CHALLENGE_PLACEHOLDER, text)
