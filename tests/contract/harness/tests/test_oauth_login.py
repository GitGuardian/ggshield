"""Tests of what the harness does for OAuth logins: form bodies, PKCE values,
and the browser of a web login (no ggshield involved: Python scripts stand in)."""

import sys
import time
from pathlib import Path

import pytest

from tests.contract.harness import oauth_state, pkce, spec
from tests.contract.harness.api_calls import Call, Request, Response
from tests.contract.harness.expected import Outputs, compare, record
from tests.contract.harness.mock_server import ReplayMockServer
from tests.contract.harness.placeholders import Placeholders
from tests.contract.harness.runner import run
from tests.contract.harness.spec import Spec


# A verifier, and its S256 challenge computed with openssl (not with pkce.py)
RFC_VERIFIER = "dBjftJeZ4CVP-mJ92K0hJ6ihr6HmL2-bAdRV4AqmnnpanY7TKdXgXu1"
RFC_CHALLENGE = "a_ufsJLWZXAATWzvsaXHEJhtsDc4VCEhiAdcwVJJcVw"
OTHER_VERIFIER = "Zq0Xw9Vr8Ut7Sy6Rz5Qa4Pb3Oc2Nd1Me0Lf9Kg8Jh7Ii6"

opens_a_browser = pytest.mark.skipif(
    sys.platform == "win32",
    reason="BROWSER is not set on Windows, so web logins are not tested there",
)


@pytest.fixture(autouse=True)
def forget_verifiers():
    """Each test may send the same verifier: forget the ones already seen."""
    pkce._SEEN_VERIFIERS.clear()
    yield
    pkce._SEEN_VERIFIERS.clear()


def test_form_bodies_are_compared_as_data() -> None:
    """
    GIVEN two form bodies with the same fields in another order and encoding
    WHEN they are compared
    THEN they are the same request; a different value is not
    """
    recorded = Request("POST", "/v1/oauth/token", body="a=1&b=x%3Ay")
    same = Request("POST", "/v1/oauth/token", body="b=x:y&a=1")
    other = Request("POST", "/v1/oauth/token", body="b=x:y&a=2")

    assert recorded.key() == same.key()
    assert recorded.key() != other.key()
    assert recorded.pretty_body() == "a=1\nb=x:y\n"


@pytest.mark.parametrize("body", ["plain text", "no-equal-sign", "a=1\nb=2", "=1"])
def test_text_bodies_are_not_forms(body: str) -> None:
    assert Request("POST", "/", body=body).pretty_body() == body.rstrip("\n") + "\n"


def test_verifier_is_collapsed_and_kept() -> None:
    body, verifier = pkce.collapse_verifier(
        f"grant_type=authorization_code&code_verifier={RFC_VERIFIER}&name=x"
    )

    assert verifier == RFC_VERIFIER
    assert (
        body == "grant_type=authorization_code&code_verifier={{code_verifier}}&name=x"
    )


def test_body_without_verifier_is_left_alone() -> None:
    assert pkce.collapse_verifier('{"a": 1}') == ('{"a": 1}', None)


def test_matching_verifier_and_challenge_pass() -> None:
    output = f"  https://x/auth/login?code_challenge={RFC_CHALLENGE}&state=s\n"

    assert pkce.check([RFC_VERIFIER], output) == []
    assert pkce.collapse_challenges(output) == (
        "  https://x/auth/login?code_challenge={{code_challenge}}&state=s\n"
    )


def test_printed_state_is_collapsed() -> None:
    output = "  https://x/auth/login?scope=scan&state=%257B%2522a%2522%257D&code=c\n"

    assert oauth_state.collapse_states(output) == (
        "  https://x/auth/login?scope=scan&state={{state}}&code=c\n"
    )


@pytest.mark.parametrize(
    ("verifiers", "output", "error"),
    [
        # A verifier the printed challenge was not made from
        ([OTHER_VERIFIER], f"?code_challenge={RFC_CHALLENGE}", "does not match"),
        # The right format, but no randomness
        (["a" * 43], f"?code_challenge={pkce.challenge_of('a' * 43)}", "not random"),
        # No challenge printed at all
        ([RFC_VERIFIER], "no URL", "found none"),
        # Too short for RFC 7636
        (["short"], f"?code_challenge={RFC_CHALLENGE}", "43 to 128"),
        # Not an S256 challenge (plain method sends the verifier itself)
        ([], "?code_challenge=abc&", "43 base64url"),
    ],
)
def test_pkce_errors(verifiers, output: str, error: str) -> None:
    errors = pkce.check(verifiers, output)

    assert len(errors) == 1
    assert error in errors[0]


def test_reused_verifier_fails() -> None:
    """
    GIVEN a login that sent a verifier
    WHEN another login sends the same one
    THEN it is reported: a constant verifier defeats PKCE
    """
    output = f"?code_challenge={RFC_CHALLENGE}&"

    assert pkce.check([RFC_VERIFIER], output) == []
    errors = pkce.check([RFC_VERIFIER], output)

    assert len(errors) == 1
    assert "not random" in errors[0]


def test_url_encoded_value_has_its_own_placeholder() -> None:
    placeholders = Placeholders({"mock_url": "http://localhost:4242"})

    assert (
        placeholders.collapse(
            "a?next=http%3A%2F%2Flocalhost%3A4242%2Fx http://localhost:4242"
        )
        == "a?next={{mock_url:urlencoded}}%2Fx {{mock_url}}"
    )


def test_port_placeholder_keeps_host_and_encoding() -> None:
    """
    GIVEN the port of the localhost server, added during the run
    WHEN outputs mention it, raw or URL-encoded
    THEN only the port is replaced: the host and the encoding are still compared
    """
    placeholders = Placeholders({})
    placeholders.add_port("callback_port", "4242")

    assert (
        placeholders.collapse("http%3A%2F%2Flocalhost%3A4242 http://127.0.0.1:4242")
        == "http%3A%2F%2Flocalhost%3A{{callback_port}}"
        " http://127.0.0.1:{{callback_port}}"
    )


# A web login in miniature: prints the authorize URL, waits for the callback
# on localhost, then claims its token from the API with the PKCE verifier.
WEB_LOGIN_SCRIPT = """
import base64, hashlib, http.server, os, subprocess, sys, time, urllib.parse
import urllib.request

verifier = "%(verifier)s"
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
challenge = challenge.decode().rstrip("=")

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        ok = query.get("state") == ["s1"] and query.get("code") == ["c0de"]
        page = "ok" if ok else "error" if "state" in query else "no-state"
        if ok:
            body = urllib.parse.urlencode(
                {"code": "c0de", "code_verifier": verifier, "redirect_uri": redirect}
            )
            urllib.request.urlopen(urllib.request.Request(
                os.environ["GITGUARDIAN_API_URL"] + "/exposed/v1/oauth/token",
                data=body.encode(),
            ), timeout=10)
        self.send_response(301)
        self.send_header("Location", "https://dash/" + page)
        self.end_headers()
        self.server.ok = ok

    def log_message(self, *args):
        pass

server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
redirect = "http://localhost:%%d" %% server.server_port
query = urllib.parse.urlencode(
    {"redirect_uri": redirect, "state": "s1", "code_challenge": challenge}
)
url = "https://dash/auth/login?" + query
print("Complete the login process at:\\n  " + url + ".")
sys.stdout.flush()
if "%(open)s" == "yes":
    words = os.environ["BROWSER"].split()
    subprocess.run([word.replace("%%s", url) for word in words], check=True)
server.timeout = %(wait)s
server.ok = False
for _ in range(%(requests)s):
    server.handle_request()
    if server.ok:
        break
sys.exit(0 if server.ok else 1)
"""


def _token_call() -> Call:
    return Call(
        request=Request(
            method="POST",
            uri="/v1/oauth/token",
            body="code=c0de&code_verifier={{code_verifier}}"
            "&redirect_uri=http://localhost:{{callback_port}}",
        ),
        response=Response(status=200, body='{"key": "k"}'),
    )


def _script(
    verifier: str = RFC_VERIFIER, open_browser: bool = True, wait=30, requests=1
) -> str:
    """The stand-in command; it handles up to `requests` calls, until one logs
    in."""
    return WEB_LOGIN_SCRIPT % {
        "verifier": verifier,
        "open": "yes" if open_browser else "no",
        "wait": wait,
        "requests": requests,
    }


def _web_login(tmp_path: Path, browser, script: str = ""):
    mock = ReplayMockServer([_token_call()])
    outputs = run(
        Spec(command=[], browser=browser),
        tmp_path / "test",
        [sys.executable, "-c", script or _script()],
        mock,
        tmp_path / "sandbox",
    )
    return outputs, mock


@opens_a_browser
def test_browser_completes_a_web_login(tmp_path: Path) -> None:
    """
    GIVEN a command that prints an authorize URL and waits on localhost
    WHEN the test gives the browser a code
    THEN the callback is called with the code and the URL's state, the token
    request matches with {{callback_port}} and {{code_verifier}}, and the
    callback's answer and the collapsed URL are in the outputs
    """
    outputs, mock = _web_login(tmp_path, {"code": "c0de"})

    assert outputs.exit_code == 0, outputs.stderr
    assert mock.errors == []
    assert mock.unused() == []
    assert outputs.browser == ["301 https://dash/ok"]
    assert "redirect_uri=http%3A%2F%2Flocalhost%3A{{callback_port}}&" in outputs.stdout
    assert "code_challenge={{code_challenge}}" in outputs.stdout


@opens_a_browser
def test_browser_can_send_another_state(tmp_path: Path) -> None:
    outputs, mock = _web_login(tmp_path, {"code": "c0de", "state": "forged"})

    assert outputs.exit_code == 1
    assert outputs.browser == ["301 https://dash/error"]
    # The command never asked for a token
    assert len(mock.unused()) == 1


@opens_a_browser
def test_browser_makes_each_call_in_order(tmp_path: Path) -> None:
    """
    GIVEN two calls for the browser: a forged state, then the genuine one
    WHEN the command handles requests until one logs in
    THEN both are answered, in that order: the forged one refused, the genuine
    one logged in (in the reverse order, the login would end before the forged
    call)
    """
    outputs, mock = _web_login(
        tmp_path,
        [{"code": "c0de", "state": "forged"}, {"code": "c0de"}],
        _script(requests=2),
    )

    assert mock.errors == []
    assert outputs.browser == ["301 https://dash/error", "301 https://dash/ok"]
    assert mock.unused() == []


@opens_a_browser
def test_call_nothing_answers_is_reported(tmp_path: Path) -> None:
    """
    GIVEN two calls for the browser
    WHEN the command handles only one request
    THEN the second call, which nothing answers, is reported, not recorded
    """
    outputs, mock = _web_login(
        tmp_path, [{"code": "c0de", "state": "forged"}, {"code": "c0de"}]
    )

    assert outputs.browser is None
    assert any("calling the localhost server failed" in e for e in mock.errors)


@opens_a_browser
def test_null_state_is_not_sent(tmp_path: Path) -> None:
    """
    GIVEN `state: null` for the browser
    WHEN the call is made
    THEN it has no state parameter at all (not an empty or "None" one)
    """
    outputs, _ = _web_login(tmp_path, {"code": "c0de", "state": None})

    assert outputs.browser == ["301 https://dash/no-state"]


@opens_a_browser
def test_developer_proxy_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    GIVEN proxy variables in the developer's environment, pointing nowhere
    WHEN a web login is run
    THEN the browser still reaches the localhost server
    """
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)

    outputs, mock = _web_login(tmp_path, {"code": "c0de"})

    assert mock.errors == []
    assert outputs.browser == ["301 https://dash/ok"]


@opens_a_browser
def test_browser_not_opened_is_reported(tmp_path: Path) -> None:
    outputs, mock = _web_login(tmp_path, {"code": "c0de"}, _script(open_browser=False))

    assert outputs.browser is None
    assert any("must open the authorize URL it printed" in e for e in mock.errors)


@opens_a_browser
def test_browser_opened_without_browser_spec_is_reported(tmp_path: Path) -> None:
    """
    GIVEN a test without `browser:`
    WHEN the command opens a browser anyway (and gets no callback)
    THEN it is reported
    """
    mock = ReplayMockServer([_token_call()])
    run(
        Spec(command=[]),
        tmp_path / "test",
        [sys.executable, "-c", _script(wait=0.1)],
        mock,
        tmp_path / "sandbox",
    )

    assert any("the command opened a browser" in e for e in mock.errors)


def test_command_not_on_localhost_is_stopped_at_once(tmp_path: Path) -> None:
    """
    GIVEN a command whose redirect_uri is not a localhost server, and which
    then waits a long time
    WHEN it is run with a browser
    THEN it is stopped at once and the reason is reported
    """
    script = "import time; print('  https://dash/a?redirect_uri=https://evil/x'); "
    script += "import sys; sys.stdout.flush(); time.sleep(60)"
    mock = ReplayMockServer([])
    start = time.monotonic()

    outputs = run(
        Spec(command=[], browser={"code": "c0de"}),
        tmp_path / "test",
        [sys.executable, "-c", script],
        mock,
        tmp_path / "sandbox",
    )

    assert time.monotonic() - start < 30
    assert outputs.browser is None
    assert any("is not http://localhost:<port>" in e for e in mock.errors)


@opens_a_browser
def test_verifier_not_matching_the_printed_challenge_fails(tmp_path: Path) -> None:
    """
    GIVEN a command whose printed challenge is right, but which sends another
    verifier in its token request
    WHEN it is run
    THEN the mismatch is reported with the API errors
    """
    mock = ReplayMockServer([_token_call()])
    # The printed challenge comes from RFC_VERIFIER, the request sends another
    script = _script().replace(
        '"code_verifier": verifier', f'"code_verifier": "{OTHER_VERIFIER}"'
    )

    run(
        Spec(command=[], browser={"code": "c0de"}),
        tmp_path / "test",
        [sys.executable, "-c", script],
        mock,
        tmp_path / "sandbox",
    )

    assert any("does not match" in error for error in mock.errors), mock.errors


def test_browser_without_authorize_url_is_reported(tmp_path: Path) -> None:
    mock = ReplayMockServer([])
    outputs = run(
        Spec(command=[], browser={"code": "c0de"}),
        tmp_path / "test",
        [sys.executable, "-c", "print('nothing to open')"],
        mock,
        tmp_path / "sandbox",
    )

    assert outputs.browser is None
    assert mock.errors == ["browser: no authorize URL with a redirect_uri was printed"]


def test_browser_answer_is_recorded_and_compared(tmp_path: Path) -> None:
    expected_dir = tmp_path / "expected"
    record(expected_dir, Outputs(0, "", "", browser=["400", "301 https://dash/ok"]))

    ok = Outputs(0, "", "", browser=["400", "301 https://dash/ok"])
    assert compare(expected_dir, ok) == []
    assert compare(expected_dir, Outputs(0, "", "", browser=["301 https://dash/ok"]))
    assert compare(expected_dir, Outputs(0, "", "", browser=None))


@pytest.mark.parametrize(
    ("browser", "message"),
    [
        ({}, "browser call 0 must be a non-empty mapping"),
        ("code", "browser call 0 must be a non-empty mapping"),
        ([], "`browser` must not be an empty list"),
        (
            [{"code": "c"}, {"code": 5}],
            "browser call 1 value for code must be a string",
        ),
    ],
)
def test_invalid_browser_spec(browser, message: str) -> None:
    errors = spec.validate({"command": ["auth", "login"], "browser": browser})

    assert len(errors) == 1
    assert message in errors[0]
