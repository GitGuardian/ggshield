"""`{{name}}` placeholders, replaced as plain text in both directions: expanded
in what a test feeds the command, collapsed back in what comes out."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote

from ggshield import __version__

from . import machine_identity
from .environment import FAKE_API_KEY
from .sandbox import Sandbox


class Placeholders:
    def __init__(
        self,
        values: Mapping[str, str],
        aliases: Optional[Mapping[str, Sequence[str]]] = None,
    ):
        """`aliases`: other values also collapsed into `{{name}}` (never expanded)."""
        self._values = dict(values)
        self._aliases = {name: list(others) for name, others in (aliases or {}).items()}
        # (port, placeholder) added during the run, see add_port()
        self._ports: List[Tuple[str, str]] = []
        self._forms: List[Tuple[str, str]] = self._build_forms()

    def _build_forms(self) -> List[Tuple[str, str]]:
        # Every spelling of every value, longest first, so the most specific
        # placeholder wins ({{cache}}/... rather than {{tmp}}/cache/...).
        # Built once per value: collapse() runs on every request, output and
        # written file.
        values = [
            *self._values.items(),
            *(
                (name, alias)
                for name, others in self._aliases.items()
                for alias in others
            ),
        ]
        forms = [
            (form, "{{" + name + "}}")
            for name, value in values
            for form in _forms_of(value)
        ]
        # URL-encoded (a URL inside a query, as in a redirect): its own
        # placeholder, so a value printed encoded where it should not be, or the
        # reverse, still shows
        forms += [
            (quote(form, safe=""), "{{" + name + ":urlencoded}}")
            for name, value in values
            for form in _forms_of(value)
            if quote(form, safe="") != form
        ]
        for port, placeholder in self._ports:
            forms += [
                (f":{port}", f":{placeholder}"),
                (f"%3A{port}", f"%3A{placeholder}"),
            ]
        return sorted(forms, key=lambda pair: len(pair[0]), reverse=True)

    def add_port(self, name: str, port: str) -> None:
        """A port known only during the run (the web login's localhost server).
        Only `:<port>` is replaced, raw or URL-encoded (`%3A<port>`), so the host
        and the encoding around it are still compared. collapse() may run in
        another thread: the list of forms is replaced in one assignment."""
        placeholder = "{{" + name + "}}"
        self._ports.append((port, placeholder))
        self._forms = self._build_forms()

    @classmethod
    def for_run(cls, sandbox: Sandbox, mock_url: str) -> Placeholders:
        return cls(
            {
                **{name: str(path) for name, path in sandbox.tracked().items()},
                "cache": str(sandbox.cache),
                # TMPDIR, and parent of all the above: longer paths are
                # replaced first, so it only catches what they don't
                "tmp": str(sandbox.root),
                "mock_url": mock_url,
                # The fake key: api_calls.yaml checks `Authorization: Token {{api_key}}`
                "api_key": FAKE_API_KEY,
                # Reports name it (SARIF): each release changes it
                "ggshield_version": __version__,
                # What honeytoken plant sends in machine_info
                **machine_identity.placeholders(),
            },
            # The command may fall back to the fixed id, see machine_identity.py
            aliases={"machine_id": machine_identity.machine_id_aliases()},
        )

    def with_value(self, name: str, value: str) -> Placeholders:
        """A copy that also turns `value` into `{{name}}`."""
        copy = Placeholders({**self._values, name: value}, self._aliases)
        copy._ports = list(self._ports)  # {{callback_port}}, added during the run
        copy._forms = copy._build_forms()
        return copy

    def expand(self, text: str, posix: bool = False, json_text: bool = False) -> str:
        """`posix`: paths with forward slashes, for a git config file, where
        git reads a backslash as an escape (`C:\\Users` is a bad config line).
        `json_text`: values escaped as in a JSON string, for a JSON file, where
        a Windows path would otherwise be an invalid escape."""
        for name, value in self._values.items():
            if posix and Path(value).is_absolute():
                value = Path(value).as_posix()
            if json_text:
                value = json.dumps(value)[1:-1]
            text = text.replace("{{" + name + "}}", value)
        return text

    def expand_value(self, value):
        """Expand placeholders in a value loaded from YAML (str, list or dict)."""
        if isinstance(value, str):
            return self.expand(value)
        if isinstance(value, list):
            return [self.expand_value(v) for v in value]
        if isinstance(value, dict):
            return {
                self.expand_value(k): self.expand_value(v) for k, v in value.items()
            }
        return value

    def collapse(self, text: str) -> str:
        """Turn real values back into placeholders, longest form first."""
        for form, placeholder in self._forms:
            text = text.replace(form, placeholder)
        return text


def _forms_of(value: str) -> Iterable[str]:
    """The spellings a value can take in an output: paths have several."""
    forms = {value}
    path = Path(value)
    if path.is_absolute():
        # macOS: /var/folders/... is a symlink to /private/var/folders/...
        forms.add(str(path.resolve()))
        forms.add(path.as_posix())
        forms.add(path.resolve().as_posix())
    # JSON output escapes backslashes (Windows paths)
    forms |= {json.dumps(f)[1:-1] for f in list(forms)}
    return [f for f in forms if f]
