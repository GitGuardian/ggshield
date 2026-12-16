"""Scrubbing the API calls recorded with --record-api, before they are saved.

Rules live in tests/contract/scrub.yaml, shared by every test. Only listed
fields change; everything else stays as the real API returned it. Each real
value replaced in a response is remembered, and replaced by the same fake
value wherever a later request sent it back (URL, body, headers), so chained
calls, such as an ID from one response used in the next request, still match
on replay.

The `request_json` rules replace fields whose value changes on every run, such
as a duration, in each request body the mock receives: on replay before the
request is matched, and with --record-api before it is saved. Only a value of
the same JSON type as the fixed one is replaced, so a wrong type still fails the
match.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import yaml

from .api_calls import ANY_VALUE, Call
from .files import read_utf8


# Response headers ggshield reads. Others are dropped when recording.
KEPT_RESPONSE_HEADERS = {
    "content-type",
    "x-app-version",
    "x-secrets-engine-version",
    "x-plugin-signature-url",
    "retry-after",
}

RULES_PATH = Path(__file__).parent.parent / "scrub.yaml"

# Real values shorter than this are not replaced in requests: a short value
# such as `12` would also hit unrelated text. None is chained by known commands.
MIN_MAPPED_VALUE_LENGTH = 4

EVERY_ITEM = "[]"


def unreviewed_paths(calls: List[Call]) -> List[str]:
    """Paths answered by the API that have no entry under response_json in
    scrub.yaml. An empty entry ({}) means "reviewed, nothing to replace"."""
    rules = yaml.safe_load(read_utf8(RULES_PATH)) or {}
    reviewed = rules.get("response_json") or {}
    paths = {urlsplit(call.request.uri).path for call in calls}
    return sorted(path for path in paths if path not in reviewed)


def scrub(calls: List[Call]) -> List[Call]:
    """Replace personal and run-specific values (rules: scrub.yaml)."""
    rules = yaml.safe_load(read_utf8(RULES_PATH)) or {}
    header_rules = {
        k.lower(): v for k, v in (rules.get("response_headers") or {}).items()
    }
    json_rules: Dict[str, Dict[str, Any]] = rules.get("response_json") or {}
    request_rules = rules.get("request_headers") or {}
    exact = [p.lower() for p in request_rules.get("exact") or []]
    presence_only = [p.lower() for p in request_rules.get("presence_only") or []]
    absence_recorded = request_rules.get("absence_recorded") or []

    mapping: Dict[str, str] = {}  # real value -> fake value, as text

    for call in calls:
        response = call.response
        headers = {}
        for name, value in response.headers.items():
            lower = name.lower()
            if lower not in KEPT_RESPONSE_HEADERS:
                continue
            if lower in header_rules:
                _remember(mapping, value, header_rules[lower])
                value = header_rules[lower]
            headers[name] = value
        response.headers = headers

        fields = json_rules.get(urlsplit(call.request.uri).path)
        if fields and response.body:
            try:
                payload = json.loads(response.body)
            except ValueError:
                payload = None
            if isinstance(payload, (dict, list)):
                for path, fake in fields.items():
                    payload, reals = _replaced(payload, _steps(path), fake)
                    for real in reals:
                        _remember(mapping, real, fake)
                response.body = json.dumps(payload)

    for call in calls:
        request = call.request
        request.uri = _apply_mapping(request.uri, mapping)
        if request.body:
            request.body = _apply_mapping(request.body, mapping)
        kept = {}
        for name, value in request.headers.items():
            if _matches_any(name, exact):
                kept[name] = _apply_mapping(value, mapping)
            elif _matches_any(name, presence_only):
                kept[name] = ANY_VALUE
        sent = {name.lower() for name in request.headers}
        for name in absence_recorded:
            if name.lower() not in sent:
                kept[name] = None  # must not be sent on replay
        request.headers = kept
    return calls


def replace_request_fields(path: str, body: Optional[str]) -> Optional[str]:
    """`body` with the fields listed for `path` under request_json in scrub.yaml
    set to their fixed value. Missing fields, and values of another JSON type
    than the fixed one, are kept."""
    rules = yaml.safe_load(read_utf8(RULES_PATH)) or {}
    fields = (rules.get("request_json") or {}).get(path)
    if not fields or not body:
        return body
    try:
        payload = json.loads(body)
    except ValueError:
        return body
    if not isinstance(payload, (dict, list)):
        return body
    for field_path, fixed in fields.items():
        payload, _ = _replaced(
            payload,
            _steps(field_path),
            fixed,
            replaces=lambda value, fixed=fixed: _same_json_type(value, fixed),
        )
    return json.dumps(payload)


def _same_json_type(value: Any, fixed: Any) -> bool:
    """True for two numbers, two strings, two booleans, two lists or two objects.
    In Python a bool is an int: it is not taken for a number here."""
    if isinstance(value, bool) or isinstance(fixed, bool):
        return isinstance(value, bool) and isinstance(fixed, bool)
    if isinstance(value, (int, float)) and isinstance(fixed, (int, float)):
        return True
    return type(value) is type(fixed)


def _steps(path: str) -> List[str]:
    """`[].policy_breaks[].incident_url` gives `[]`, `policy_breaks`, `[]`, `incident_url`."""
    steps = []
    for part in path.split("."):
        name = part.rstrip("[]")
        if name:
            steps.append(name)
        steps += [EVERY_ITEM] * ((len(part) - len(name)) // len(EVERY_ITEM))
    return steps


def _replaced(
    node: Any,
    steps: List[str],
    fake: Any,
    replaces: Callable[[Any], bool] = lambda value: True,
) -> Tuple[Any, List[Any]]:
    """Return `node` with the values at `steps` set to `fake`, and the real values
    replaced. Missing fields are skipped, and empty values (null, "") and values
    `replaces` refuses are kept."""
    if not steps:
        if node is None or node == "" or not replaces(node):
            return node, []
        return fake, [node]
    step, rest = steps[0], steps[1:]
    if step == EVERY_ITEM:
        if not isinstance(node, list):
            return node, []
        results = [_replaced(item, rest, fake, replaces) for item in node]
        return [item for item, _ in results], [r for _, reals in results for r in reals]
    if not isinstance(node, dict) or step not in node:
        return node, []
    value, reals = _replaced(node[step], rest, fake, replaces)
    return {**node, step: value}, reals


def _remember(mapping: Dict[str, str], real: Any, fake: Any) -> None:
    if real is None or isinstance(real, bool) or fake is None:
        return
    real_text, fake_text = str(real), str(fake)
    if real_text != fake_text and len(real_text) >= MIN_MAPPED_VALUE_LENGTH:
        mapping[real_text] = fake_text


def _apply_mapping(text: str, mapping: Dict[str, str]) -> str:
    """Replace whole values only: `1234` is not replaced inside `912345`."""
    for real in sorted(mapping, key=len, reverse=True):
        text = re.sub(
            rf"(?<![A-Za-z0-9_]){re.escape(real)}(?![A-Za-z0-9_])",
            lambda _, fake=mapping[real]: fake,
            text,
        )
    return text


def _matches_any(name: str, patterns: List[str]) -> bool:
    """Case-insensitive; a trailing * matches any suffix (GGShield-Machine-*)."""
    lower = name.lower()
    return any(
        lower.startswith(p[:-1]) if p.endswith("*") else lower == p for p in patterns
    )
