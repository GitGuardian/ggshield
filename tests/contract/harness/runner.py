"""Run the command of one contract test once, and collect what comes out.

Each run gets a fresh sandbox, seeded from the test's input folders, and talks
to `server` (replaying api_calls.yaml, or recording against the real API). Outputs
are cleaned (colours, line endings) and real paths, the mock URL and the fake
key are turned back into placeholders.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import threading
import time
from pathlib import Path
from typing import IO, Dict, List, Optional, Tuple

from . import oauth_state, pkce
from .browser import FakeBrowser, install_recorder
from .environment import build_env
from .expected import Outputs
from .expected_files import WrittenFiles, bytes_keys
from .mock_server import MockServer
from .placeholders import Placeholders
from .sandbox import COMMAND_UMASK, FileState, Sandbox, changes
from .spec import Spec
from .text import unix_newlines


COMMAND_TIMEOUT = 120  # seconds

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class SetupError(Exception):
    """A setup step failed, or `cwd` is not a folder after setup."""


def run(
    spec: Spec,
    test_folder: Path,
    ggshield: List[str],
    server: MockServer,
    sandbox_root: Path,
    inherits_access: bool = False,
) -> Outputs:
    """Run `ggshield` (or the test's `program`) + the test's arguments in a
    sandbox at `sandbox_root` (see Sandbox.create for `inherits_access`)."""
    sandbox = Sandbox.create(sandbox_root, inherits_access)
    with server as mock, sandbox.permissions_restored():
        placeholders = Placeholders.for_run(sandbox, mock.url).with_value(
            "ggshield", _hook_executable(ggshield)
        )
        # The ggshield under test, for a git hook script in work/
        placeholders = placeholders.with_value(
            "ggshield_command", _shell_command(ggshield)
        )
        # Requests are matched and recorded with placeholders, as
        # api_calls.yaml stores them; replayed answers get the real values
        mock.normalize = placeholders.collapse
        mock.expand = placeholders.expand
        sandbox.seed(test_folder, placeholders.expand)
        recorder = install_recorder(sandbox.root, web_login=spec.browser is not None)
        env = build_env(
            sandbox, mock.url, placeholders.expand_value(spec.env), browser=recorder
        )
        # The test's env is for the command: setup steps run without it
        setup_env = build_env(sandbox, mock.url)
        for step in spec.setup:
            _run_setup_step(placeholders.expand_value(step), sandbox.work, setup_env)
        cwd = sandbox.work / spec.cwd if spec.cwd else sandbox.work
        if not cwd.is_dir():
            raise SetupError(f"`cwd` is not a folder after setup: {spec.cwd}")
        before = _snapshot(sandbox)
        browser = (
            FakeBrowser(
                placeholders.expand_value(spec.callbacks()), placeholders, sandbox.root
            )
            if spec.browser is not None
            else None
        )
        program = [spec.program] if spec.program else ggshield
        exit_code, stdout, stderr = _run_command(
            program + placeholders.expand_value(spec.command),
            cwd,
            env,
            placeholders.expand(spec.stdin).encode() if spec.stdin else b"",
            browser,
        )
        written, deleted = changes(before, _snapshot(sandbox))
        # Reported with the API calls, as a test failure: never recorded
        if browser is not None:
            browser_result = browser.finish()
            mock.errors.extend(browser.errors)
        else:
            browser_result = None
            opened = sandbox.root / "opened_urls.txt"
            if opened.exists():
                mock.errors.append(
                    "the command opened a browser, but the test gives none"
                    f" (browser: in test.yaml): {opened.read_text().strip()}"
                )
        # The token request is where the verifier was sent
        mock.errors.extend(pkce.check(mock.code_verifiers, clean(stdout + stderr)))

    if len(mock.command_ids) == 1:
        placeholders = placeholders.with_value("command_id", *mock.command_ids)

    def output(text: str) -> str:
        collapsed = pkce.collapse_challenges(placeholders.collapse(clean(text)))
        return oauth_state.collapse_states(collapsed)

    return Outputs(
        exit_code=exit_code,
        stdout=output(stdout),
        stderr=output(stderr),
        written=WrittenFiles.from_changes(
            written,
            deleted,
            placeholders.collapse,
            raw_keys=bytes_keys(test_folder / "expected"),
        ),
        browser=browser_result,
    )


def _hook_executable(ggshield: List[str]) -> str:
    """The path ggshield writes into the hooks it installs (the AI hook of
    `machine setup`), shown as `{{ggshield}}`: argv[0] of the command under
    test. Python run as `-m ggshield` sees its `__main__.py`; the Rust
    dispatcher is found next to its canonical path."""
    if ggshield[1:] == ["-m", "ggshield"]:
        import ggshield as package

        return str(Path(package.__file__).parent / "__main__.py")
    return str(Path(ggshield[0]).resolve())


def _shell_command(argv: List[str]) -> str:
    """A command as a POSIX shell command line. Git runs hooks with sh on
    Windows too, so the program is written with forward slashes."""
    return shlex.join([Path(argv[0]).as_posix(), *argv[1:]])


def _run_command(
    argv: List[str],
    cwd: Path,
    env: Dict[str, str],
    stdin: bytes,
    browser: Optional[FakeBrowser],
) -> Tuple[int, str, str]:
    """Run the command; (exit code, stdout, stderr). With a browser, stdout is
    read while the command runs, for the authorize URL."""
    options = dict(
        cwd=cwd,
        env=env,
        umask=COMMAND_UMASK,  # Ignored on Windows
        # No controlling terminal: hidden prompts (getpass) read /dev/tty
        # when there is one, and would wait for the developer instead of
        # reading stdin. Ignored on Windows.
        start_new_session=True,
    )
    if browser is None:
        proc = subprocess.run(
            argv, input=stdin, capture_output=True, timeout=COMMAND_TIMEOUT, **options
        )
        return proc.returncode, _decode(proc.stdout), _decode(proc.stderr)

    popen = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **options,
    )
    stdout, stderr = bytearray(), bytearray()

    def read(stream: IO[bytes], buffer: bytearray) -> None:
        # The authorize URL may be printed on stdout or stderr. Whatever feed()
        # does, the stream is read to its end: a command blocked on a full
        # pipe would only end with the timeout.
        for chunk in iter(lambda: stream.read1(65536), b""):  # type: ignore[attr-defined]
            buffer.extend(chunk)
            try:
                browser.feed(clean(_decode(bytes(buffer))))
            except Exception as error:  # A harness bug: shown, not a hang
                browser.errors.append(f"browser: {error!r}")
                browser.gave_up.set()

    readers = [
        threading.Thread(target=read, args=(popen.stdout, stdout)),
        threading.Thread(target=read, args=(popen.stderr, stderr)),
    ]
    for reader in readers:
        reader.start()
    try:
        try:
            assert popen.stdin is not None
            popen.stdin.write(stdin)
            popen.stdin.close()
        except BrokenPipeError:
            pass  # The command exited without reading stdin
        exit_code = _wait(popen, browser)
    except BaseException:
        # Timeout, Ctrl-C...: the command runs in its own session, so nothing
        # else stops it (subprocess.run does the same)
        popen.kill()
        popen.wait()
        raise
    finally:
        for reader in readers:
            reader.join()
    return exit_code, _decode(bytes(stdout)), _decode(bytes(stderr))


def _wait(popen: subprocess.Popen, browser: FakeBrowser) -> int:
    """Wait for the command; stop it as soon as the browser cannot answer it,
    rather than wait for the command's own timeout."""
    deadline = time.monotonic() + COMMAND_TIMEOUT
    while True:
        try:
            return popen.wait(timeout=0.1)
        except subprocess.TimeoutExpired:
            if browser.gave_up.is_set():
                popen.kill()
                return popen.wait()
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(popen.args, COMMAND_TIMEOUT)


def _decode(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def _snapshot(sandbox: Sandbox) -> Dict[str, FileState]:
    try:
        return sandbox.snapshot()
    except PermissionError as error:
        raise SetupError(
            "A file in the sandbox can't be read, so written files can't be"
            f" compared: {error.filename}. A chmod setup step may restrict"
            " folders, not files that are compared."
        ) from error


def _run_setup_step(step: List[str], cwd: Path, env: Dict[str, str]) -> None:
    proc = subprocess.run(
        step, cwd=cwd, env=env, capture_output=True, timeout=COMMAND_TIMEOUT
    )
    if proc.returncode != 0:
        raise SetupError(
            f"Setup step failed (exit code {proc.returncode}): {step}\n"
            + clean(_decode(proc.stdout + proc.stderr))
        )


def clean(text: str) -> str:
    """Remove what never matters: colours and Windows line endings."""
    return _ANSI_ESCAPE.sub("", unix_newlines(text))
