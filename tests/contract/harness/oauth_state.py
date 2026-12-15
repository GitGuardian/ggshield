"""The state of an OAuth login, which the command may make random.

The authorize URL that the command prints holds a `state` that the browser
sends back (see browser.py). Its value cannot be recorded: it is shown as
{{state}}. Whether it is checked is up to the callback, which refuses a wrong
state.
"""

from __future__ import annotations

import re


STATE_PLACEHOLDER = "{{state}}"

_PRINTED_STATE = re.compile(r"(?<=[?&]state=)[^&\s]+")


def collapse_states(text: str) -> str:
    return _PRINTED_STATE.sub(STATE_PLACEHOLDER, text)
