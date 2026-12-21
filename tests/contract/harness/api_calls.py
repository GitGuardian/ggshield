"""api_calls.yaml: the API calls of a test, recorded once and replayed by the
mock server. Scrubbing before saving is in scrub.py.

Format:

    calls:
      - request:
          method: GET
          uri: /v1/health            # path and query, no host
          headers:                   # only these are checked; others ignored
            Authorization: Token {{api_key}}   # compared exactly
            User-Agent: '*'                    # must be present, any value
          body: null                 # text, or null; JSON and form bodies
                                     # (a=1&b=2) are compared as data. In a
                                     # JSON body, a string "{{match:<regex>}}"
                                     # matches any string the regex fully matches
        response:
          status: 200
          headers: {Content-Type: application/json, X-App-Version: v0.0.0-test}
          body: '{"detail": "Valid API key."}'
          delay: 3                   # optional, hand-written: seconds the mock
                                     # waits before answering (timeouts)
"""

from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import parse_qsl, urlsplit

import yaml

from .files import read_utf8, write_utf8
from .text import canonical_json, comparable_data, diff, indent


# Request header value meaning "must be present, any value"
ANY_VALUE = "*"

# A JSON body string of a recorded call matching any string the regex fully
# matches, for a value the command generates (a random name)
_MATCH_PATTERN = re.compile(r"^\{\{match:(.*)\}\}$", re.DOTALL)

# Scan endpoints and where their body holds the documents: None for a body that
# is the list itself. ggshield can send the documents in any order (`secret scan
# path` keeps the files in a set), so their order is not compared. The answer
# holds one result per document, in the order of the documents: the replayed
# answer follows the order of the request (reordered_answer).
DOCUMENT_LISTS: Dict[str, Optional[str]] = {
    "/v1/multiscan": None,
    "/v1/scan/create-incidents": "documents",
}


@dataclass
class Request:
    method: str
    uri: str
    body: Optional[str] = None
    # In api_calls.yaml: the headers checked (value, ANY_VALUE, or None for "must
    # not be sent"). For an incoming request: every header it was sent with.
    headers: Dict[str, Optional[str]] = field(default_factory=dict)

    def key(self) -> Tuple[str, str, Tuple[Tuple[str, str], ...], str]:
        """What two requests must share to be the same request.

        Query parameters are compared as a sorted list, JSON bodies as data. The
        API reads `True` like `true` and a null member like a missing one, so
        these compare as equal.
        """
        parts = urlsplit(self.uri)
        query = tuple(
            sorted(
                (name, _comparable_query_value(value))
                for name, value in parse_qsl(parts.query, keep_blank_values=True)
            )
        )
        return (self.method.upper(), parts.path, query, self.pretty_body())

    def matches(self, request: Request) -> bool:
        """Whether `request` is this recorded call: the same key, once the
        values its `{{match:...}}` patterns accept are read as the patterns."""
        return self.key() == request.resolved_against(self).key()

    def resolved_against(self, entry: Request) -> Request:
        """A copy whose JSON body has each value that a `{{match:...}}` pattern
        of `entry` accepts replaced by that pattern."""
        try:
            pattern_data = json.loads(entry.body or "")
            data = json.loads(self.body or "")
        except ValueError:
            return self
        resolved = _resolve_patterns(pattern_data, data)
        if resolved == data:
            return self
        return Request(
            method=self.method,
            uri=self.uri,
            body=json.dumps(resolved),
            headers=self.headers,
        )

    def path(self) -> str:
        return urlsplit(self.uri).path

    def query(self) -> Dict[str, List[str]]:
        params: Dict[str, List[str]] = {}
        for name, value in parse_qsl(urlsplit(self.uri).query, keep_blank_values=True):
            params.setdefault(name, []).append(value)
        return params

    def pretty_body(self) -> str:
        """The body as compared: JSON pretty-printed with sorted keys and without
        null members, with the documents of a scan endpoint sorted, else as is.
        On Windows, \\ reads as / in the strings of a JSON body: ggshield sends
        paths with \\ there, and recordings come from Linux or macOS."""
        if not self.body:
            return ""
        try:
            payload = comparable_data(_without_null_members(json.loads(self.body)))
        except ValueError:
            pass
        else:
            documents = self.documents()
            if documents is not None:
                payload = _with_documents(
                    payload, self.path(), sorted(documents, key=canonical_json)
                )
            return canonical_json(payload)
        fields = form_fields(self.body)
        if fields is not None:
            return "".join(f"{name}={value}\n" for name, value in sorted(fields))
        return self.body if self.body.endswith("\n") else self.body + "\n"

    def documents(self) -> Optional[List[Any]]:
        """The documents of a request to a scan endpoint (DOCUMENT_LISTS), as
        compared (pretty_body), or None for another request or body."""
        if self.path() not in DOCUMENT_LISTS or not self.body:
            return None
        try:
            payload = comparable_data(_without_null_members(json.loads(self.body)))
        except ValueError:
            return None
        member = DOCUMENT_LISTS[self.path()]
        if member is not None:
            payload = payload.get(member) if isinstance(payload, dict) else None
        return payload if isinstance(payload, list) else None

    def describe(self) -> str:
        text = f"{self.method.upper()} {self.uri}"
        if self.body:
            text += "\n  body:\n" + indent(self.pretty_body())
        return text


def reordered_answer(entry: Request, actual: Request, body: str) -> str:
    """`body`, the recorded answer to `entry`, with its results in the order of
    the documents of `actual`, a request that matches `entry`. An answer that
    is not one result per document, such as an error, is returned as is."""
    recorded, sent = entry.documents(), actual.documents()
    if recorded is None or sent is None or recorded == sent:
        return body
    try:
        results = json.loads(body)
    except ValueError:
        return body
    if not isinstance(results, list) or len(results) != len(recorded):
        return body
    # Equal documents get their results in the recorded order
    positions: Dict[str, List[int]] = {}
    for index, document in enumerate(recorded):
        positions.setdefault(canonical_json(document), []).append(index)
    return json.dumps(
        [results[positions[canonical_json(document)].pop(0)] for document in sent]
    )


def _with_documents(payload: Any, path: str, documents: List[Any]) -> Any:
    """`payload`, the body of a request to `path`, with `documents` in place of
    its documents."""
    member = DOCUMENT_LISTS[path]
    return documents if member is None else {**payload, member: documents}


def form_fields(body: str) -> Optional[List[Tuple[str, str]]]:
    """The fields of an application/x-www-form-urlencoded body, or None when
    `body` is not one (text without `=`, spaces or line breaks)."""
    if any(char in body for char in " \n\r\t"):
        return None
    try:
        fields = parse_qsl(body, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return None
    return fields if fields and all(name for name, _ in fields) else None


def _resolve_patterns(pattern_data: Any, data: Any) -> Any:
    """`data` with each string that the `{{match:...}}` pattern at the same
    place in `pattern_data` fully matches replaced by the pattern."""
    if isinstance(pattern_data, str) and isinstance(data, str):
        found = _MATCH_PATTERN.match(pattern_data)
        if found and re.fullmatch(found.group(1), data, re.DOTALL):
            return pattern_data
        return data
    if isinstance(pattern_data, dict) and isinstance(data, dict):
        return {
            name: (
                _resolve_patterns(pattern_data[name], value)
                if name in pattern_data
                else value
            )
            for name, value in data.items()
        }
    if isinstance(pattern_data, list) and isinstance(data, list):
        return [
            (
                _resolve_patterns(pattern_data[index], value)
                if index < len(pattern_data)
                else value
            )
            for index, value in enumerate(data)
        ]
    return data


def _comparable_query_value(value: str) -> str:
    """`value` as compared: a boolean in lower case, any other value as is."""
    return value.lower() if value.lower() in ("true", "false") else value


def _without_null_members(data: Any) -> Any:
    """`data` without the members of its objects that are null."""
    if isinstance(data, dict):
        return {
            name: _without_null_members(value)
            for name, value in data.items()
            if value is not None
        }
    if isinstance(data, list):
        return [_without_null_members(item) for item in data]
    return data


def explain_mismatch(actual: Request, entry: Request) -> str:
    """What differs between a request and a recorded call with the same method
    and path: query parameters, then a diff of the bodies."""
    parts = []
    actual = actual.resolved_against(entry)
    actual_query, entry_query = actual.query(), entry.query()
    for name in sorted(set(actual_query) | set(entry_query)):
        actual_values = [_comparable_query_value(i) for i in actual_query.get(name, [])]
        entry_values = [_comparable_query_value(i) for i in entry_query.get(name, [])]
        if actual_values != entry_values:
            parts.append(
                f"query parameter {name!r}: recorded {entry_query.get(name)},"
                f" actual {actual_query.get(name)}"
            )
    if actual.pretty_body() != entry.pretty_body():
        parts.append(
            "body differs:\n"
            + diff(entry.pretty_body(), actual.pretty_body(), "api_calls.yaml")
        )
    return "\n".join(parts) or "no difference found in query or body"


def check_headers(entry: Request, actual: Request) -> List[str]:
    """Errors for the headers a recorded call lists that the request lacks or
    sends with another value. Headers the entry does not list are ignored."""
    sent = {name.lower(): value for name, value in actual.headers.items()}
    errors = []
    for name, expected in entry.headers.items():
        value = sent.get(name.lower())
        if expected is None:
            if value is not None:
                errors.append(f"header {name}: must not be sent, actual {value!r}")
            continue
        if value is None:
            errors.append(f"header {name} missing")
        elif expected != ANY_VALUE and value != expected:
            errors.append(f"header {name}: recorded {expected!r}, actual {value!r}")
    return errors


def closest_entry(request: Request, entries: List[Request]) -> Optional[Request]:
    """The entry with the same method and path whose body is the most similar."""
    candidates = [
        entry
        for entry in entries
        if entry.method.upper() == request.method.upper()
        and entry.path() == request.path()
    ]
    if not candidates:
        return None
    return max(
        candidates,
        key=lambda entry: difflib.SequenceMatcher(
            None, entry.pretty_body(), request.resolved_against(entry).pretty_body()
        ).ratio(),
    )


@dataclass
class Response:
    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    # Seconds the mock waits before answering, to reach the command's timeout
    delay: float = 0.0


@dataclass
class Call:
    request: Request
    response: Response


def load(path: Path) -> List[Call]:
    """The calls in api_calls.yaml; no file means no API call expected."""
    if not path.exists():
        return []
    data = yaml.safe_load(read_utf8(path)) or {}
    calls = []
    for index, entry in enumerate(data.get("calls", [])):
        req, resp = entry["request"], entry["response"]
        calls.append(
            Call(
                request=Request(
                    method=req["method"],
                    uri=req["uri"],
                    body=req.get("body"),
                    headers={
                        k: None if v is None else str(v)
                        for k, v in (req.get("headers") or {}).items()
                    },
                ),
                response=Response(
                    status=int(resp.get("status", 200)),
                    headers=dict(resp.get("headers") or {}),
                    body=resp.get("body") or "",
                    delay=_delay(path, index, resp.get("delay")),
                ),
            )
        )
    return calls


def _delay(path: Path, index: int, value: Any) -> float:
    if value is None:
        return 0.0
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(
            f"{path}: call {index}: `delay` must be a number of seconds, 0 or"
            f" more, got {value!r}"
        )
    return float(value)


def _number(value: float) -> Union[int, float]:
    """`3.0` as 3, as it is written by hand."""
    return int(value) if value.is_integer() else value


def save(path: Path, calls: List[Call]) -> None:
    # Stable order: parallel calls arrive in any order
    ordered = sorted(calls, key=lambda call: call.request.key())
    data = {
        "calls": [
            {
                "request": {
                    "method": call.request.method,
                    "uri": call.request.uri,
                    "headers": dict(sorted(call.request.headers.items())),
                    "body": call.request.body,
                },
                "response": {
                    "status": call.response.status,
                    "headers": call.response.headers,
                    "body": call.response.body,
                    **(
                        {"delay": _number(call.response.delay)}
                        if call.response.delay
                        else {}
                    ),
                },
            }
            for call in ordered
        ]
    }
    write_utf8(
        path, yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100)
    )
