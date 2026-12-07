"""The browser of a web login, played by the harness (`browser:` in test.yaml).

A web login prints an authorize URL whose redirect_uri is a server the command
starts on localhost, opens that URL in the browser, then waits for the dashboard
to send the browser back to the server with a code. Here, once the URL shows
up in the output, the server is called directly, once per entry of `browser:`,
with its query parameters and the state of the URL. The command then claims its
token from the mock, as it would from the API.

What the server answers (a redirect to the dashboard's success or error page)
is what the user's browser would show: it is kept as the `browser` output.

The command is also given a browser to open (BROWSER, see environment.py): a
Python script that only writes down the URL. The URL opened must be the one printed.
"""

from __future__ import annotations

import re
import sys
import threading
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urlsplit

import requests

from .placeholders import Placeholders


CALLBACK_TIMEOUT = 60  # seconds

# The authorize URL, wherever it is printed; a trailing `.` ends the sentence
# it is in
_AUTHORIZE_URL = re.compile(r"https?://\S+?[?&]redirect_uri=\S+")
_LOCALHOST_CALLBACK = re.compile(r"http://localhost:(\d+)/?")

Callback = Dict[str, Optional[str]]

# The browser the command opens: writes the URL down, one per line. A Python
# script rather than a shell script, so that it runs on Windows too.
_RECORDER = """import pathlib, sys
with open(pathlib.Path(__file__).with_name("opened_urls.txt"), "a", newline="\\n") as f:
    f.write(sys.argv[1] + "\\n")
"""


def install_recorder(folder: Path, web_login: bool) -> str:
    """Write the browser script in `folder`; the value of BROWSER that runs it.

    `<python> <script> %s`: Python's `webbrowser` splits such a command with
    shlex and replaces `%s` with the URL; the Rust port splits it at spaces. So
    the paths are written with / (shlex drops \\) and, for a web login
    (`browser:` in test.yaml), must have no space. Other cases only check
    that no browser is opened, so they run anyway (a stray open may then go
    unnoticed).
    """
    script = folder / "browser.py"
    script.write_text(_RECORDER, encoding="utf-8")
    words = [Path(sys.executable).as_posix(), script.as_posix()]
    if web_login and any(re.search(r"\s", word) for word in words):
        raise ValueError(f"web logins need paths without spaces: {words}")
    return " ".join(words + ["%s"])


class FakeBrowser:
    def __init__(
        self,
        callbacks: List[Callback],
        placeholders: Placeholders,
        recorder_folder: Path,
    ) -> None:
        self._callbacks = callbacks
        self._placeholders = placeholders
        self._opened_urls = recorder_folder / "opened_urls.txt"
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._url: Optional[str] = None
        self._answers: List[str] = []
        # Problems of the test or of the command, reported as test failures
        self.errors: List[str] = []
        # Set when the command cannot be answered: the runner stops it rather
        # than wait for its own timeout
        self.gave_up = threading.Event()

    def feed(self, output: str) -> None:
        """Called with stdout, or stderr, as printed so far; calls the server
        once the authorize URL is complete (followed by a line break)."""
        with self._lock:
            if self._thread is not None or self.gave_up.is_set():
                return
            match = _AUTHORIZE_URL.search(output)
            if match is None or "\n" not in output[match.end() :]:
                return
            try:
                self._start(match.group().rstrip("."))
            except ValueError as error:  # urlsplit: a malformed URL
                self._give_up(f"the authorize URL cannot be parsed: {error}")

    def _start(self, url: str) -> None:
        params = parse_qs(urlsplit(url).query)
        redirect_uri = (params.get("redirect_uri") or [""])[0]
        port = _LOCALHOST_CALLBACK.fullmatch(redirect_uri)
        if port is None:
            self._give_up(
                "the redirect_uri of the authorize URL is not"
                f" http://localhost:<port>: {redirect_uri!r}"
            )
            return
        self._url = url
        # Requests and outputs show {{callback_port}}: it changes every run
        self._placeholders.add_port("callback_port", port.group(1))
        state = (params.get("state") or [None])[0]
        base = redirect_uri.rstrip("/") + "/?"
        urls = []
        for callback in self._callbacks:
            query = {"state": state, **callback}
            urls.append(
                base + urlencode({k: v for k, v in query.items() if v is not None})
            )
        self._thread = threading.Thread(target=self._call, args=(urls,))
        self._thread.start()

    def _give_up(self, error: str) -> None:
        self.errors.append(f"browser: {error}")
        self.gave_up.set()

    def _call(self, urls: List[str]) -> None:
        # Not through the developer's proxy (http_proxy...): the server is local
        session = requests.Session()
        session.trust_env = False
        for url in urls:
            try:
                response = session.get(
                    url, allow_redirects=False, timeout=CALLBACK_TIMEOUT
                )
            except requests.RequestException as error:
                self._give_up(f"calling the localhost server failed: {error}")
                return
            location = response.headers.get("Location")
            self._answers.append(
                f"{response.status_code} {location}"
                if location
                else str(response.status_code)
            )

    def finish(self) -> Optional[List[str]]:
        """The `browser` output once the command has exited, or None when the
        server could not be called (see `errors`)."""
        with self._lock:
            thread = self._thread
        if thread is None:
            if not self.errors:
                self.errors.append(
                    "browser: no authorize URL with a redirect_uri was printed"
                )
            return None
        thread.join()
        self._check_opened_url()
        if self.errors:
            return None
        return [self._placeholders.collapse(answer) for answer in self._answers]

    def _check_opened_url(self) -> None:
        try:
            opened = self._opened_urls.read_text().splitlines()
        except FileNotFoundError:
            opened = []
        if opened != [self._url]:
            self.errors.append(
                "browser: the command must open the authorize URL it printed,"
                f" once, with $BROWSER.\n  printed: {self._url}\n  opened: {opened}"
            )
