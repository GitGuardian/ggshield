"""Local stand-in for the GitGuardian API.

Replay mode answers from api_calls.yaml and checks every request. Record mode
(--record-api) forwards each request to the real API with the developer's key
and keeps the exchange; the caller scrubs it before saving api_calls.yaml.

It is a separate HTTP server, not an in-process patch, so it serves the Python
and the Rust implementation the same way.
"""

from __future__ import annotations

import json
import socket
import socketserver
import sys
import threading
import time
from abc import ABC, abstractmethod
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Set
from urllib.parse import urlsplit

import requests

from . import pkce, scrub
from .api_calls import (
    Call,
    Request,
    Response,
    check_headers,
    closest_entry,
    explain_mismatch,
    reordered_answer,
)


# ggshield treats a localhost API URL as a self-hosted instance and prefixes
# API paths with this (ON_PREMISE_API_URL_PATH_PREFIX), so every request to the
# mock must carry it: a request without it is reported. The mock removes it once;
# api_calls.yaml stores paths without it, so they read the same whatever
# instance they were recorded on. HasMySecretLeaked calls (GITGUARDIAN_HMSL_URL)
# carry no prefix: when a test needs them, give HMSL its own path on the mock.
ON_PREMISE_PREFIX = "/exposed"

COMMAND_ID_HEADER = "GGShield-Command-Id"

# How often serve_forever() checks for shutdown. With the stdlib's 0.5 s, a test
# waits 0.25 s on average for its mock to stop after the command
FAST_SHUTDOWN_POLL = 0.01
STDLIB_SHUTDOWN_POLL = 0.5


class _LoopbackServer(ThreadingHTTPServer):
    # On Windows, SO_REUSEADDR lets a bind share a port another socket listens on;
    # SO_EXCLUSIVEADDRUSE makes that bind fail, so _loopback_servers() tries another
    allow_reuse_address = sys.platform != "win32"

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        # HTTPServer.server_bind() also looks up the host's name (getfqdn), which
        # sometimes takes 35 s on macOS runners; nothing here reads server_name
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class _IPv6Server(_LoopbackServer):
    address_family = socket.AF_INET6


def _loopback_servers(handler: Any, fast: bool) -> List[ThreadingHTTPServer]:
    """Servers on one port of 127.0.0.1 and, if the host has IPv6, of ::1.
    Clients try ::1 first for `localhost`, and on Windows a refused connection
    takes about 2 s before they fall back to 127.0.0.1."""
    if not fast:
        return [ThreadingHTTPServer(("127.0.0.1", 0), handler)]
    for _ in range(20):
        ipv4_server = _LoopbackServer(("127.0.0.1", 0), handler)
        try:
            port = ipv4_server.server_address[1]
            return [ipv4_server, _IPv6Server(("::1", port), handler)]
        except OSError:  # port taken on ::1, or no IPv6
            ipv4_server.server_close()
    return [_LoopbackServer(("127.0.0.1", 0), handler)]


# Hop-by-hop or recomputed headers never copied to the client.
_SKIPPED_HEADERS = {
    "content-length",
    "transfer-encoding",
    "content-encoding",
    "connection",
}


class MockServer(ABC):
    """A local HTTP server standing in for the GitGuardian API. Subclasses
    decide how each request is answered."""

    def __init__(self, stdlib_defaults: bool = False) -> None:
        """`stdlib_defaults`: the stdlib's server as is: IPv4 only, a host name
        lookup on start, and a 0.5 s shutdown poll."""
        self._lock = threading.Lock()
        # Turns real values back into placeholders ({{work}}, ...) before a
        # request is matched or recorded. Set by the test once the sandbox and
        # the mock URL are known.
        self.normalize: Callable[[str], str] = lambda text: text
        # The reverse, for the recorded answers served on replay
        self.expand: Callable[[str], str] = lambda text: text
        # Problems with the requests ggshield sent, reported by the test
        self.errors: List[str] = []
        self.command_ids: Set[str] = set()
        # PKCE verifiers sent in OAuth token requests, replaced by
        # {{code_verifier}} in the request; checked after the run (pkce.py)
        self.code_verifiers: List[str] = []

        server = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw_body = self.rfile.read(length) if length else b""
                uri = self.path
                if not uri.startswith(ON_PREMISE_PREFIX + "/"):
                    with server._lock:
                        server.errors.append(
                            f"{self.command} {server.normalize(uri)}: request without"
                            f" the {ON_PREMISE_PREFIX} prefix: ggshield treats"
                            " localhost as self-hosted, so every API request must"
                            f" start with {ON_PREMISE_PREFIX}"
                        )
                    body = b"contract test mock: missing /exposed prefix"
                    self.send_response(404)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                uri = uri[len(ON_PREMISE_PREFIX) :]
                command_id = self.headers.get(COMMAND_ID_HEADER)
                if command_id:
                    with server._lock:
                        server.command_ids.add(command_id)
                body = raw_body.decode("utf-8", "replace") if raw_body else None
                body, verifier = pkce.collapse_verifier(body)
                if verifier is not None:
                    with server._lock:
                        server.code_verifiers.append(verifier)
                if body:
                    body = scrub.replace_request_fields(
                        urlsplit(uri).path, server.normalize(body)
                    )
                request = Request(
                    method=self.command,
                    uri=server.normalize(uri),
                    body=body or None,
                    headers={
                        name: server.normalize(value)
                        for name, value in self.headers.items()
                    },
                )
                response = server._answer(request, uri, dict(self.headers), raw_body)
                if response.delay:
                    # Outside the lock: other requests are answered meanwhile
                    time.sleep(response.delay)
                try:
                    self._send(response)
                except (BrokenPipeError, ConnectionResetError):
                    # A delayed answer the command no longer waits for
                    pass

            def _send(self, response: Response) -> None:
                # Standard reason phrase ("OK", "Not Found"); ggshield never reads it
                self.send_response(response.status)
                for name, value in response.headers.items():
                    if name.lower() not in _SKIPPED_HEADERS:
                        self.send_header(name, value)
                body = response.body.encode("utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _handle

            def log_message(self, format, *args):  # noqa: A002 - silence stderr
                pass

        self._servers = _loopback_servers(Handler, fast=not stdlib_defaults)
        poll = STDLIB_SHUTDOWN_POLL if stdlib_defaults else FAST_SHUTDOWN_POLL
        self._threads = [
            threading.Thread(target=httpd.serve_forever, args=(poll,), daemon=True)
            for httpd in self._servers
        ]

    @property
    def url(self) -> str:
        # `localhost`, not 127.0.0.1: ggshield only accepts a plain-HTTP API URL
        # for localhost (ggshield/core/url_utils.py, api_to_dashboard_url).
        port = self._servers[0].server_address[1]
        return f"http://localhost:{port}"

    def __enter__(self) -> "MockServer":
        for thread in self._threads:
            thread.start()
        return self

    def __exit__(self, *exc) -> None:
        # ::1 first: while it listens, its IPv4 port must stay taken
        for httpd, thread in reversed(list(zip(self._servers, self._threads))):
            httpd.shutdown()
            httpd.server_close()
            thread.join()

    @abstractmethod
    def _answer(
        self,
        request: Request,
        real_uri: str,
        headers: Dict[str, str],
        raw_body: bytes,
    ) -> Response:
        """The response to `request` (normalized); the raw parts are for
        forwarding."""


class ReplayMockServer(MockServer):
    """Answers from api_calls.yaml, and checks every request against it."""

    def __init__(self, calls: List[Call], stdlib_defaults: bool = False):
        super().__init__(stdlib_defaults)
        # Calls not made yet; a call is removed once a request matches it
        self._remaining = list(calls)

    def _answer(
        self,
        request: Request,
        real_uri: str,
        headers: Dict[str, str],
        raw_body: bytes,
    ) -> Response:
        with self._lock:
            # Any unused call with the same content: calls may come in any
            # order (some run in parallel threads).
            for index, call in enumerate(self._remaining):
                if call.request.matches(request):
                    del self._remaining[index]
                    # Reported, but still answered: one wrong header should not
                    # cascade into unrelated failures
                    for error in check_headers(call.request, request):
                        self.errors.append(
                            f"{request.method.upper()} {request.uri}: {error}"
                        )
                    body = reordered_answer(call.request, request, call.response.body)
                    return Response(
                        status=call.response.status,
                        headers=call.response.headers,
                        body=_expanded(body, self.expand),
                        delay=call.response.delay,
                    )
            message = f"Request not in api_calls.yaml:\n  {request.describe()}"
            closest = closest_entry(request, [c.request for c in self._remaining])
            if closest is not None:
                message += (
                    "\nClosest entry in api_calls.yaml (same method and path):\n"
                    + explain_mismatch(request, closest)
                )
            self.errors.append(message)
        # 404 rather than 5xx: ggshield retries 5xx, which would only slow the
        # failure down.
        return Response(
            status=404,
            headers={"Content-Type": "application/json"},
            body=json.dumps(
                {"detail": "contract test mock: request not in api_calls.yaml"}
            ),
        )

    def unused(self) -> List[str]:
        """Errors for recorded calls the command never made."""
        return [
            f"Call in api_calls.yaml never made:\n  {call.request.describe()}"
            for call in self._remaining
        ]


class RecordMockServer(MockServer):
    """--record-api: forwards each request to the real API with the
    developer's key, and keeps the exchange, with placeholders in the request
    and in the answer. The caller scrubs it before saving api_calls.yaml."""

    def __init__(
        self,
        real_api_url: str,
        real_api_key: str,
        stdlib_defaults: bool = False,
    ):
        super().__init__(stdlib_defaults)
        self._real_api_url = real_api_url.rstrip("/")
        self._real_api_key = real_api_key
        self.recorded: List[Call] = []
        # Requests that could not be forwarded ("GET /v1/health: <error>")
        self.failed: List[str] = []

    def _answer(
        self,
        request: Request,
        real_uri: str,
        headers: Dict[str, str],
        raw_body: bytes,
    ) -> Response:
        # Forward the real request, record the normalized one
        forwarded = {
            k: v
            for k, v in headers.items()
            if k.lower() not in ("host", "content-length", "authorization")
        }
        forwarded["Authorization"] = f"Token {self._real_api_key}"
        try:
            real = requests.request(
                request.method,
                self._real_api_url + real_uri,
                headers=forwarded,
                data=raw_body or None,
                timeout=60,
            )
        except requests.RequestException as error:
            with self._lock:
                self.failed.append(f"{request.method} {request.uri}: {error}")
            return Response(
                status=502,
                headers={},
                body=f"contract test proxy: could not reach the real API ({error})",
            )
        response = Response(
            status=real.status_code,
            headers=dict(real.headers),
            body=real.text,
        )
        # The command gets the real answer. The recorded one gets placeholders
        # too: the API can send back a value of the request, such as a path.
        recorded = Response(
            status=response.status,
            headers=response.headers,
            body=self.normalize(real.text),
        )
        with self._lock:
            self.recorded.append(Call(request=request, response=recorded))
        return response


def _expanded(body: str, expand: Callable[[str], str]) -> str:
    """`body` with its placeholders expanded. In a JSON body only the strings
    are expanded, so a Windows path is escaped."""
    if not body:
        return body
    try:
        payload = json.loads(body)
    except ValueError:
        return expand(body)
    return json.dumps(_expanded_json(payload, expand))


def _expanded_json(value: Any, expand: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return expand(value)
    if isinstance(value, list):
        return [_expanded_json(item, expand) for item in value]
    if isinstance(value, dict):
        return {expand(k): _expanded_json(v, expand) for k, v in value.items()}
    return value
