import json
import platform
from collections import namedtuple
from typing import Any, Dict, List
from unittest.mock import ANY, Mock, patch

import click
import pytest
import requests
from click import Command, Context, Group
from pygitguardian import GGClient
from pygitguardian.models import (
    APITokensResponse,
    Detail,
    Match,
    MultiScanResult,
    PolicyBreak,
    ScanResult,
)

from ggshield import __version__
from ggshield.core.cache import Cache
from ggshield.core.config.user_config import SecretConfig
from ggshield.core.errors import (
    ExitCode,
    MissingScopesError,
    QuotaLimitReachedError,
    ServiceUnavailableError,
    UnexpectedError,
)
from ggshield.core.scan import (
    Commit,
    DecodeError,
    ScanContext,
    ScanMode,
    Scannable,
    StringScannable,
)
from ggshield.core.scanner_ui.scanner_ui import ScannerUI
from ggshield.utils.git_shell import Filemode
from ggshield.utils.os import get_os_info
from ggshield.verticals.secret import Results, SecretScanner
from ggshield.verticals.secret.secret_scanner import (
    _SIZE_METADATA_OVERHEAD,
    handle_scan_chunk_error,
)
from tests.unit.conftest import (
    _MULTIPLE_SECRETS_PATCH,
    _NO_SECRET_PATCH,
    _ONE_LINE_AND_MULTILINE_PATCH,
    _SIMPLE_SECRET_TOKEN,
    API_TOKENS_RESPONSE_SCAN_CREATE_INCIDENTS_SCOPES,
    API_TOKENS_RESPONSE_SCAN_SCOPES,
    GG_TEST_TOKEN,
    UNCHECKED_SECRET_PATCH,
    my_vcr,
)


ExpectedScan = namedtuple(
    "expectedScan", ("exit_code", "matches", "first_match", "want")
)
_EXPECT_NO_SECRET = {
    "content": "@@ -0,0 +1 @@\n+this is a patch without secret\n",
    "filename": "commit://patch/test",
    "filemode": Filemode.NEW,
}


@pytest.mark.parametrize(
    "name,input_patch,expected",
    [
        (
            "multiple_secrets",
            _MULTIPLE_SECRETS_PATCH,
            ExpectedScan(
                ExitCode.SCAN_FOUND_PROBLEMS, matches=4, first_match="", want=None
            ),
        ),
        (
            "simple_secret",
            UNCHECKED_SECRET_PATCH,
            ExpectedScan(
                ExitCode.SCAN_FOUND_PROBLEMS,
                matches=1,
                first_match=GG_TEST_TOKEN,
                want=None,
            ),
        ),
        (
            "one_line_and_multiline_patch",
            _ONE_LINE_AND_MULTILINE_PATCH,
            ExpectedScan(
                ExitCode.SCAN_FOUND_PROBLEMS, matches=1, first_match=None, want=None
            ),
        ),
        (
            "no_secret",
            _NO_SECRET_PATCH,
            ExpectedScan(
                exit_code=0, matches=0, first_match=None, want=_EXPECT_NO_SECRET
            ),
        ),
    ],
    ids=[
        "_MULTIPLE_SECRETS",
        "_SIMPLE_SECRET",
        "_ONE_LINE_AND_MULTILINE_PATCH",
        "_NO_SECRET",
    ],
)
def test_scan_patch(client, cache, name: str, input_patch: str, expected: ExpectedScan):
    commit = Commit.from_patch(input_patch)

    with my_vcr.use_cassette(name):
        scanner = SecretScanner(
            client=client,
            cache=cache,
            scan_context=ScanContext(
                scan_mode=ScanMode.PATH,
                command_path="external",
            ),
            secret_config=SecretConfig(),
        )
        results = scanner.scan(commit.get_files(), scanner_ui=Mock())
        for result in results.results:
            if result.secrets:
                assert len(result.secrets[0].matches) == expected.matches
                if expected.first_match:
                    assert result.secrets[0].matches[0].match == expected.first_match
            else:
                assert result.secrets == []

            if expected.want:
                assert result.filename == expected.want["filename"]
                assert result.filemode == expected.want["filemode"]


@pytest.mark.parametrize(
    "unscannable_type",
    [
        "EMPTY",
        "TOO_BIG",
        "BINARY",
        "FILE_NOT_FOUND",
    ],
)
def test_scanner_skips_unscannable_files(client, fs, cache, unscannable_type: str):
    """
    GIVEN a Scannable which is not scannable
    WHEN Scanner.scan() is called on it
    THEN it skips it
    AND the progress callback is called
    """
    mock = Mock(spec=Scannable)
    if unscannable_type == "EMPTY":
        mock.is_longer_than.return_value = False
        mock.content = ""
    elif unscannable_type == "TOO_BIG":
        mock.is_longer_than.return_value = True
    elif unscannable_type == "BINARY":
        mock.is_longer_than.side_effect = DecodeError
    elif unscannable_type == "FILE_NOT_FOUND":
        mock.is_longer_than.side_effect = FileNotFoundError

    scanner_ui = Mock(spec=ScannerUI)

    scanner = SecretScanner(
        client=client,
        cache=cache,
        scan_context=ScanContext(
            scan_mode=ScanMode.PATH,
            command_path="external",
        ),
        check_api_key=False,
        secret_config=SecretConfig(),
    )
    scanner.scan([mock], scanner_ui=scanner_ui)

    scanner_ui.on_skipped.assert_called_once()


def test_handle_scan_error_api_key():
    detail = Detail("Invalid GitGuardian API key.")
    detail.status_code = 401
    with pytest.raises(click.UsageError):
        handle_scan_chunk_error(detail, [])


@pytest.mark.parametrize(
    "detail, status_code, chunk",
    [
        pytest.param(
            Detail("Too many documents to scan"),
            400,
            [StringScannable(content="", url="/example") for _ in range(21)],
            id="too many documents",
        ),
        pytest.param(
            Detail(
                "[\"filename:: [ErrorDetail(string='Ensure this field has no more than 256 characters.', code='max_length')]\", '', '', '']"  # noqa
            ),
            400,
            [
                StringScannable(
                    content="still valid", url="/home/user/too/long/file/name"
                ),
                StringScannable(content="", url="valid"),
                StringScannable(content="", url="valid"),
                StringScannable(content="", url="valid"),
            ],
            id="single file exception",
        ),
    ],
)
def test_handle_scan_error(detail, status_code, chunk, capsys, snapshot):
    detail.status_code = status_code
    handle_scan_chunk_error(detail, chunk)
    captured = capsys.readouterr()
    assert captured.err == snapshot


def test_scan_source_uuid_not_found():
    detail = Detail(detail="Source not found.", status_code=400)
    with pytest.raises(UnexpectedError):
        handle_scan_chunk_error(detail, Mock())


def test_handle_scan_quota_limit_reached():
    detail = Detail(detail="Quota limit reached.", status_code=403)
    with pytest.raises(QuotaLimitReachedError):
        handle_scan_chunk_error(detail, Mock())


@pytest.mark.parametrize("status_code", [403, 404, 406, 408, 409, 413, 422, 429, 499])
def test_handle_scan_chunk_error_server_did_not_scan(status_code: int):
    """
    GIVEN the API answers a chunk with a status meaning it did not scan it
    (rate limit, a gateway, proxy or firewall refusing it, timeout)
    WHEN handle_scan_chunk_error() is called
    THEN it raises ServiceUnavailableError instead of letting the chunk be dropped,
    so --no-fail-on-server-error can still let a hook through
    """
    detail = Detail(detail="Nope", status_code=status_code)
    with pytest.raises(ServiceUnavailableError, match=f"HTTP {status_code}"):
        handle_scan_chunk_error(detail, [])


@pytest.mark.parametrize(
    "body",
    [
        pytest.param("IP address not allowed", id="GitGuardian answer"),
        pytest.param("Nope", id="proxy plain text"),
        pytest.param("<html><body>Forbidden</body></html>", id="proxy page"),
        pytest.param("", id="empty"),
    ],
)
def test_handle_scan_chunk_error_forbidden_network_hint(body: str):
    """
    GIVEN a 403 on a chunk
    WHEN handle_scan_chunk_error() is called
    THEN the error suggests checking the network, since a proxy's plain-text
    answer cannot be told apart from one from GitGuardian
    """
    detail = Detail(detail=body, status_code=403)
    with pytest.raises(ServiceUnavailableError) as exc_info:
        handle_scan_chunk_error(detail, [])
    assert "IP allowlist" in exc_info.value.message


@patch("pygitguardian.GGClient.multi_content_scan")
def test_scan_proxy_page_with_status_200_is_not_a_scan(scan_mock: Mock, client):
    """
    GIVEN a proxy that answers a chunk with an HTML page and status 200
    WHEN SecretScanner.scan() is called
    THEN it raises ServiceUnavailableError, like for other refusals
    """
    scan_mock.return_value = Detail("<html>Sign in</html>", 200)
    scanner = SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(scan_mode=ScanMode.PATH, command_path="ggshield"),
        check_api_key=False,
        secret_config=SecretConfig(),
    )
    with pytest.raises(ServiceUnavailableError, match="HTTP 200"):
        scanner.scan([StringScannable(url="f", content="x")], scanner_ui=Mock())


@pytest.mark.parametrize(
    "body",
    [
        pytest.param('[{"policy_break_count": 1}]', id="list"),
        pytest.param(' {"detail": "x"}', id="object"),
    ],
)
@patch("pygitguardian.GGClient.multi_content_scan")
def test_scan_unreadable_scan_result_is_not_skippable(
    scan_mock: Mock, client, body: str
):
    """
    GIVEN a chunk answered with status 200 and a JSON body py-gitguardian did not
    read as a scan result (e.g. a content type rewritten by a proxy)
    WHEN SecretScanner.scan() is called
    THEN it raises an error --no-fail-on-server-error does not skip, since the
    body may hold a secret
    """
    scan_mock.return_value = Detail(body, 200)
    scanner = SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(scan_mode=ScanMode.PATH, command_path="ggshield"),
        check_api_key=False,
        secret_config=SecretConfig(),
    )
    with pytest.raises(UnexpectedError):
        scanner.scan([StringScannable(url="f", content="x")], scanner_ui=Mock())


def test_handle_scan_chunk_error_shortens_long_bodies():
    """
    GIVEN a proxy answers a chunk with a long plain-text body
    WHEN handle_scan_chunk_error() is called
    THEN the error only quotes the start of it
    """
    detail = Detail(detail="x" * 500, status_code=429)
    with pytest.raises(ServiceUnavailableError) as exc_info:
        handle_scan_chunk_error(detail, [])
    assert "x" * 100 in exc_info.value.message
    assert "x" * 101 not in exc_info.value.message


def test_handle_scan_chunk_error_payload_too_large_names_the_files():
    """
    GIVEN a proxy answers a chunk with a 413
    WHEN handle_scan_chunk_error() is called
    THEN the error names the files of the chunk, since retrying never helps
    """
    detail = Detail(detail="Request Entity Too Large", status_code=413)
    chunk = [
        StringScannable(content="a", url="big.bin"),
        StringScannable(content="b", url="other.txt"),
    ]
    with pytest.raises(ServiceUnavailableError) as exc_info:
        handle_scan_chunk_error(detail, chunk)
    assert "big.bin" in exc_info.value.message
    assert "other.txt" in exc_info.value.message


def test_handle_scan_chunk_error_does_not_print_html_pages():
    """
    GIVEN a proxy answers a chunk with an HTML error page
    WHEN handle_scan_chunk_error() is called
    THEN the error names the status without dumping the page
    """
    detail = Detail(
        detail="<html><body>Too Many Requests</body></html>", status_code=429
    )
    with pytest.raises(ServiceUnavailableError) as exc_info:
        handle_scan_chunk_error(detail, [])
    assert "HTTP 429" in exc_info.value.message
    assert "<html>" not in exc_info.value.message


def test_scan_source_uuid_not_found_whatever_the_status():
    """
    GIVEN the API reports the source as not found with a status other than 400
    WHEN handle_scan_chunk_error() is called
    THEN it raises instead of letting the chunk be dropped
    """
    detail = Detail(detail="Source not found.", status_code=404)
    with pytest.raises(UnexpectedError, match="source was not found"):
        handle_scan_chunk_error(detail, Mock())


def _multi_scan_result_with_secret(match: str = "leak") -> MultiScanResult:
    policy_break = PolicyBreak(
        break_type="leak",
        policy="Secrets detection",
        detector_name="leak",
        detector_group_name="leak",
        documentation_url=None,
        validity="valid",
        known_secret=False,
        matches=[
            Match(
                match=match,
                match_type="apikey",
                line_start=0,
                line_end=0,
                index_start=0,
                index_end=1,
            )
        ],
    )
    result = MultiScanResult(
        [ScanResult(policy_break_count=1, policy_breaks=[policy_break], policies=[])]
    )
    result.status_code = 200
    return result


def _scan_one_document_per_chunk(
    scan_mock: Mock,
    client: GGClient,
    monkeypatch: pytest.MonkeyPatch,
    responses: List[Any],
) -> Results:
    """
    Scan one document per chunk, the API answering chunk i with responses[i]:
    a response object, or an exception to raise. Chunks are collected in
    submission order.
    """
    monkeypatch.setenv("GG_MAX_DOCS", "1")
    by_content = {f"content{i}": response for i, response in enumerate(responses)}

    def scan(documents: List[Dict[str, str]], *args: Any, **kwargs: Any) -> Any:
        response = by_content[documents[0]["document"]]
        if isinstance(response, Exception):
            raise response
        return response

    scan_mock.side_effect = scan
    scanner = SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(scan_mode=ScanMode.PATH, command_path="ggshield"),
        check_api_key=False,
        secret_config=SecretConfig(),
    )
    scannables = [
        StringScannable(url=f"file{i}", content=content)
        for i, content in enumerate(by_content)
    ]
    with patch("concurrent.futures.as_completed", side_effect=list):
        return scanner.scan(scannables, scanner_ui=Mock())


@patch("pygitguardian.GGClient.multi_content_scan")
def test_scanners_sharing_a_cache_keep_each_others_secrets(
    scan_mock: Mock, client: GGClient, cache: Cache
):
    """
    GIVEN two scanners sharing the cache of one command, as the commit batches
    of a commit range do, each finding a different secret
    WHEN both scans end
    THEN the cache file lists both secrets
    """
    scan_mock.side_effect = [
        _multi_scan_result_with_secret("first"),
        _multi_scan_result_with_secret("second"),
    ]
    for url in ("commit://a/file", "commit://b/file"):
        scanner = SecretScanner(
            client=client,
            cache=cache,
            scan_context=ScanContext(scan_mode=ScanMode.PATH, command_path="ggshield"),
            check_api_key=False,
            secret_config=SecretConfig(),
        )
        scanner.scan([StringScannable(url=url, content="content")], scanner_ui=Mock())

    saved = json.loads(cache.cache_path.read_text())["last_found_secrets"]
    names = sorted(secret["name"] for secret in saved)
    assert names == ["leak - commit://a/file", "leak - commit://b/file"]


@pytest.mark.parametrize(
    "refusal",
    [
        pytest.param(Detail("Too many requests", 429), id="429"),
        pytest.param(Detail("Bad gateway", 503), id="503"),
        pytest.param(requests.exceptions.ConnectionError("boom"), id="unreachable"),
        pytest.param(Detail("<html>Sign in</html>", 200), id="200 proxy page"),
    ],
)
@pytest.mark.parametrize("refused_first", [True, False])
@patch("pygitguardian.GGClient.multi_content_scan")
def test_scan_reports_secrets_found_next_to_a_refused_chunk(
    scan_mock: Mock,
    client: GGClient,
    monkeypatch: pytest.MonkeyPatch,
    refusal: Any,
    refused_first: bool,
):
    """
    GIVEN one chunk with a secret and one chunk the API did not scan
    WHEN SecretScanner.scan() is called
    THEN the secret is returned instead of being discarded with the scan, so
    --no-fail-on-server-error cannot turn a found secret into a pass
    AND the failure is part of the results, for the JSON report
    """
    responses = [refusal, _multi_scan_result_with_secret()]
    if not refused_first:
        responses.reverse()

    results = _scan_one_document_per_chunk(scan_mock, client, monkeypatch, responses)

    assert results.has_secrets
    assert len(results.errors) == 1
    assert results.errors[0].description.startswith("Some files were not scanned")


@patch("pygitguardian.GGClient.multi_content_scan")
def test_scan_fails_when_a_chunk_is_refused_and_no_secret_is_found(
    scan_mock: Mock, client: GGClient, monkeypatch: pytest.MonkeyPatch
):
    """
    GIVEN one clean chunk and one chunk the API did not scan
    WHEN SecretScanner.scan() is called
    THEN it raises instead of reporting the scan as clean
    """
    responses = [
        _clean_multi_scan_result([{}]),
        Detail("Too many requests", 429),
    ]
    with pytest.raises(ServiceUnavailableError):
        _scan_one_document_per_chunk(scan_mock, client, monkeypatch, responses)


@pytest.mark.parametrize("forbidden_first", [True, False])
@patch("pygitguardian.GGClient.multi_content_scan")
def test_scan_refusal_that_cannot_be_skipped_wins(
    scan_mock: Mock,
    client: GGClient,
    monkeypatch: pytest.MonkeyPatch,
    forbidden_first: bool,
):
    """
    GIVEN one chunk refused for lack of quota and one throttled with a 429
    WHEN SecretScanner.scan() is called
    THEN the quota error is raised whatever the order, so
    --no-fail-on-server-error cannot skip it
    """
    responses = [Detail("Quota limit reached.", 403), Detail("Too many requests", 429)]
    if not forbidden_first:
        responses.reverse()

    with pytest.raises(QuotaLimitReachedError):
        _scan_one_document_per_chunk(scan_mock, client, monkeypatch, responses)


def test_scan_merge_commit(client, cache):
    """
    GIVEN a merge commit in which a secret was inserted
    WHEN it is scanned
    THEN the secret is found
    """
    commit = Commit.from_patch(
        f"""
commit ca68e177596982fa38f181aa9944340a359748d2
Merge: 2c023f8 502d03c
Author: Aurelien Gateau <aurelien.gateau@gitguardian.com>
Date:   Thu Sep 5 18:39:58 2024 +0200

    Merge branch 'feature'
\0::100644 100644 100644 7601807 5716ca5 8c27e55 MM\0f\0\0diff --cc f
index 7601807,5716ca5..8c27e55
--- a/f
+++ b/f
@@@ -1,1 -1,1 +1,2 @@@
- baz
 -bar
++username=owly
++password={_SIMPLE_SECRET_TOKEN}
"""
    )

    with my_vcr.use_cassette("test_scan_merge_commit"):
        scanner = SecretScanner(
            client=client,
            cache=cache,
            scan_context=ScanContext(
                scan_mode=ScanMode.PATH,
                command_path="external",
            ),
            secret_config=SecretConfig(),
        )
        results = scanner.scan(commit.get_files(), scanner_ui=Mock())
        secrets = results.results[0].secrets
        assert len(secrets) == 1

        matches = {m.match_type: m.match for m in secrets[0].matches}
        assert matches["username"] == "owly"
        assert matches["password"] == _SIMPLE_SECRET_TOKEN


@pytest.mark.parametrize(
    "api_response, expected_exception, message",
    [
        (
            Detail(detail="Unexpected response"),
            UnexpectedError,
            "Unexpected response",
        ),
        (
            APITokensResponse.from_dict(API_TOKENS_RESPONSE_SCAN_SCOPES),
            MissingScopesError,
            "Token is missing the required scope incidents:read to perform this operation.",
        ),
    ],
)
def test_with_incident_details_error(
    monkeypatch, client, cache, api_response, expected_exception, message
):
    monkeypatch.setattr(client, "read_metadata", Mock(return_value=None))
    monkeypatch.setattr(client, "api_tokens", Mock(return_value=api_response))
    with pytest.raises(expected_exception) as exc_info:
        SecretScanner(
            client=client,
            cache=cache,
            scan_context=ScanContext(
                scan_mode=ScanMode.PATH,
                command_path="external",
            ),
            check_api_key=True,
            secret_config=SecretConfig(with_incident_details=True),
        )
        assert message in str(exc_info.value)


@patch("pygitguardian.GGClient.multi_content_scan")
def test_request_headers(scan_mock: Mock, client):
    """
    GIVEN a commit to scan
    WHEN SecretScanner.scan() is called on it
    THEN GGClient.multi_content_scan() is called with the correct values for
    `extra_headers`
    """
    c = Commit.from_patch(UNCHECKED_SECRET_PATCH)

    scan_result = ScanResult(policy_break_count=0, policy_breaks=[], policies=[])
    multi_scan_result = MultiScanResult([scan_result])
    multi_scan_result.status_code = 200
    scan_mock.return_value = multi_scan_result

    with Context(Command("bar"), info_name="bar") as ctx:
        os_name, os_version = get_os_info()
        ctx.parent = Context(Group("foo"), info_name="foo")
        scanner = SecretScanner(
            client=client,
            cache=Cache(),
            scan_context=ScanContext(
                scan_mode=ScanMode.PATH,
                command_path=ctx.command_path,
            ),
            check_api_key=False,
            secret_config=SecretConfig(),
        )
        scanner.scan(c.get_files(), scanner_ui=Mock())
    scan_mock.assert_called_with(
        ANY,
        {
            "GGShield-Version": __version__,
            "GGShield-Command-Path": "foo bar",
            "GGShield-Command-Id": ANY,
            "GGShield-OS-Name": os_name,
            "GGShield-OS-Version": os_version,
            "GGShield-Python-Version": platform.python_version(),
            "GGShield-Machine-Id": ANY,
            "GGShield-Machine-Username": ANY,
            "mode": "path",
            "scan_options": ANY,
        },
        all_secrets=True,
    )


@pytest.mark.parametrize(
    "filename_only,expected_filename",
    [
        pytest.param(True, "config.py", id="filename_only"),
        pytest.param(False, "src/app/config.py", id="full_path"),
    ],
)
@patch("pygitguardian.GGClient.multi_content_scan")
def test_scan_filename_only(scan_mock: Mock, client, filename_only, expected_filename):
    """
    GIVEN a scannable with a nested path
    WHEN SecretScanner.scan() is called with the filename_only option
    THEN GGClient.multi_content_scan() receives only the basename as `filename`,
    otherwise it receives the full path
    """
    scannable = StringScannable(url="src/app/config.py", content="content")

    scan_result = ScanResult(policy_break_count=0, policy_breaks=[], policies=[])
    multi_scan_result = MultiScanResult([scan_result])
    multi_scan_result.status_code = 200
    scan_mock.return_value = multi_scan_result

    scanner = SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(
            scan_mode=ScanMode.PATH,
            command_path="ggshield",
        ),
        check_api_key=False,
        secret_config=SecretConfig(filename_only=filename_only),
    )
    scanner.scan([scannable], scanner_ui=Mock())

    documents = scan_mock.call_args[0][0]
    assert documents == [{"document": "content", "filename": expected_filename}]


@pytest.mark.parametrize("ignore_known_secrets", (True, False))
@patch("pygitguardian.GGClient.multi_content_scan")
def test_scan_ignore_known_secrets(scan_mock: Mock, client, ignore_known_secrets):
    """
    GIVEN a call multi_content_scan returning two policy breaks, one known and the other unknown
    WHEN -
    THEN the known policy break is ignored iff ignore_known_secrets is True
    """
    scannable = StringScannable(url="localhost", content="known\nunknown")
    known_secret = PolicyBreak(
        break_type="known",
        policy="Secrets detection",
        detector_name="known",
        detector_group_name="known",
        documentation_url=None,
        validity="valid",
        known_secret=True,
        matches=[
            Match(
                match="known",
                match_type="apikey",
                line_start=0,
                line_end=0,
                index_start=0,
                index_end=1,
            )
        ],
    )
    unknown_secret = PolicyBreak(
        break_type="unknown",
        policy="Secrets detection",
        detector_name="unknown",
        detector_group_name="unknown",
        documentation_url=None,
        validity="valid",
        known_secret=False,
        matches=[
            Match(
                match="unknown",
                match_type="apikey",
                line_start=0,
                line_end=0,
                index_start=0,
                index_end=1,
            )
        ],
    )

    scan_result = ScanResult(
        policy_break_count=1, policy_breaks=[known_secret, unknown_secret], policies=[]
    )
    multi_scan_result = MultiScanResult([scan_result])
    multi_scan_result.status_code = 200
    scan_mock.return_value = multi_scan_result

    scanner = SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(
            scan_mode=ScanMode.PATH,
            command_path="ggshield",
        ),
        check_api_key=False,
        secret_config=SecretConfig(ignore_known_secrets=ignore_known_secrets),
    )
    results = scanner.scan([scannable], scanner_ui=Mock())

    if ignore_known_secrets:
        assert [
            pbreak.detector_display_name for pbreak in results.results[0].secrets
        ] == ["unknown"]
    else:
        assert [
            pbreak.detector_display_name for pbreak in results.results[0].secrets
        ] == [
            "known",
            "unknown",
        ]


@patch("pygitguardian.GGClient.multi_content_scan")
def test_scan_opaque_exception_raises_unexpected_error(scan_mock: Mock, client):
    """
    GIVEN a call to multi_content_scan raising a generic, opaque exception
    (e.g. an internal bug, JSON decode failure, SSL failure other than the
    requests.exceptions.ConnectionError class, ...)
    WHEN calling scanner.scan
    THEN an UnexpectedError is raised — NOT ServiceUnavailableError. This
    guarantees that --no-fail-on-server-error cannot silently skip scans on
    failures whose nature we don't recognize.
    """
    scannable = StringScannable(url="localhost", content="known\nunknown")

    scan_mock.side_effect = Exception("dummy")

    scanner = SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(
            scan_mode=ScanMode.PATH,
            command_path="ggshield",
        ),
        check_api_key=False,
        secret_config=SecretConfig(),
    )
    with pytest.raises(UnexpectedError, match="Scanning failed.*"):
        scanner.scan([scannable], scanner_ui=Mock())


@pytest.mark.parametrize(
    "exception",
    [
        pytest.param(requests.exceptions.ConnectionError("boom"), id="ConnectionError"),
        pytest.param(requests.exceptions.Timeout("boom"), id="Timeout"),
        # A 502, 503 or 504 still there once the session's retries are exhausted
        pytest.param(requests.exceptions.RetryError("boom"), id="RetryError"),
    ],
)
@patch("pygitguardian.GGClient.multi_content_scan")
def test_scan_connectivity_exception_raises_service_unavailable(
    scan_mock: Mock, client, exception
):
    """
    GIVEN multi_content_scan raises a known connectivity exception
    WHEN calling scanner.scan
    THEN a ServiceUnavailableError is raised, so git hook / CI commands can
    honor --no-fail-on-server-error for genuine network failures.
    """
    scannable = StringScannable(url="localhost", content="known\nunknown")

    scan_mock.side_effect = exception

    scanner = SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(
            scan_mode=ScanMode.PATH,
            command_path="ggshield",
        ),
        check_api_key=False,
        secret_config=SecretConfig(),
    )
    with pytest.raises(ServiceUnavailableError, match="Scanning failed.*"):
        scanner.scan([scannable], scanner_ui=Mock())


@patch("pygitguardian.GGClient.multi_content_scan")
def test_all_secrets_is_used(scan_mock: Mock, client):
    """
    GIVEN one secret ignored in backend, and one not ignored
    WHEN calling scanner.scan with the all_secrets option set to False
    THEN secrets excluded by the backend are ignored
    """
    scannable = StringScannable(url="localhost", content="known\nunknown")
    matches = [
        Match(
            match="known",
            match_type="apikey",
            line_start=0,
            line_end=0,
            index_start=0,
            index_end=1,
        )
    ]
    secret = PolicyBreak(
        break_type="not-excluded",
        policy="Secrets detection",
        detector_name="not-excluded",
        detector_group_name="not-excluded",
        documentation_url=None,
        validity="valid",
        matches=matches,
    )
    excluded_secret = PolicyBreak(
        break_type="excluded",
        policy="Secrets detection",
        detector_name="excluded",
        detector_group_name="excluded",
        documentation_url=None,
        validity="valid",
        matches=matches,
        is_excluded=True,
        exclude_reason="dummy",
    )

    scan_result = ScanResult(
        policy_break_count=1, policy_breaks=[secret, excluded_secret], policies=[]
    )
    multi_scan_result = MultiScanResult([scan_result])
    multi_scan_result.status_code = 200
    scan_mock.return_value = multi_scan_result

    scanner = SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(
            scan_mode=ScanMode.PATH,
            command_path="ggshield",
        ),
        check_api_key=False,
        secret_config=SecretConfig(),
    )
    results = scanner.scan([scannable], scanner_ui=Mock())
    assert [pbreak.detector_display_name for pbreak in results.results[0].secrets] == [
        "not-excluded"
    ]


@patch("pygitguardian.GGClient.api_tokens")
@patch("pygitguardian.GGClient.scan_and_create_incidents")
def test_source_uuid_is_used(
    scan_and_create_incidents_mock: Mock, api_tokens_mock: Mock, client
):
    """
    GIVEN a source_uuid is provided in the secret config
    WHEN calling scanner.scan
    THEN scan_and_create_incidents is called with the correct source_uuid
    """
    scannable = StringScannable(url="localhost", content="test content")
    source_uuid = "test-source-uuid"

    api_tokens_mock.return_value = APITokensResponse.from_dict(
        API_TOKENS_RESPONSE_SCAN_CREATE_INCIDENTS_SCOPES
    )
    scan_result = ScanResult(policy_break_count=0, policy_breaks=[], policies=[])
    multi_scan_result = MultiScanResult([scan_result])
    multi_scan_result.status_code = 200
    scan_and_create_incidents_mock.return_value = multi_scan_result

    scanner = SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(
            scan_mode=ScanMode.PATH,
            command_path="ggshield",
        ),
        check_api_key=False,
        secret_config=SecretConfig(source_uuid=source_uuid),
    )
    scanner.scan([scannable], scanner_ui=Mock())

    scan_and_create_incidents_mock.assert_called_once()
    args, _ = scan_and_create_incidents_mock.call_args
    assert args[1] == source_uuid


@pytest.mark.parametrize(
    "api_response, expected_exception, message",
    [
        (
            Detail(detail="Unexpected response"),
            UnexpectedError,
            "Unexpected response",
        ),
        (
            APITokensResponse.from_dict(API_TOKENS_RESPONSE_SCAN_SCOPES),
            MissingScopesError,
            "Token is missing the required scope scan:create_incidents to perform this operation.",
        ),
    ],
)
def test_with_source_uuid_error(
    monkeypatch, client, cache, api_response, expected_exception, message
):
    """
    GIVEN a source_uuid is provided in the secret config
    WHEN creating a SecretScanner with check_api_key=True
    AND the token scope check fails
    THEN a correct error is raised during check_client_api_key
    """
    monkeypatch.setattr(
        client, "read_metadata", Mock(return_value=None)
    )  # Success for API key check
    monkeypatch.setattr(client, "api_tokens", Mock(return_value=api_response))
    with pytest.raises(expected_exception) as exc_info:
        SecretScanner(
            client=client,
            cache=cache,
            scan_context=ScanContext(
                scan_mode=ScanMode.PATH,
                command_path="external",
            ),
            check_api_key=True,  # This will trigger check_client_api_key with source_uuid
            secret_config=SecretConfig(source_uuid="test-uuid"),
        )
        assert message in str(exc_info.value)


def _scanner_with_payload_budget(
    client: GGClient, monkeypatch: pytest.MonkeyPatch, budget: int
) -> SecretScanner:
    # `client` is session-scoped: monkeypatch restores the limit after the test
    monkeypatch.setattr(
        client, "maximum_payload_size", budget + _SIZE_METADATA_OVERHEAD
    )
    return SecretScanner(
        client=client,
        cache=Cache(),
        scan_context=ScanContext(scan_mode=ScanMode.PATH, command_path="ggshield"),
        check_api_key=False,
        secret_config=SecretConfig(),
    )


def _clean_multi_scan_result(
    documents: List[Dict[str, str]], *args: Any, **kwargs: Any
) -> MultiScanResult:
    result = MultiScanResult(
        [
            ScanResult(policy_break_count=0, policy_breaks=[], policies=[])
            for _ in documents
        ]
    )
    result.status_code = 200
    return result


@patch("pygitguardian.GGClient.multi_content_scan")
def test_chunks_fit_the_payload_cap_once_json_encoded(
    scan_mock: Mock, client: GGClient, monkeypatch: pytest.MonkeyPatch
):
    """
    GIVEN documents whose raw size fits the payload budget but whose JSON encoding
    (escaped quotes, newlines, non-ASCII) does not
    WHEN SecretScanner.scan() is called on them
    THEN they are split so that every request body fits the budget
    """
    budget = 2000
    content = '"\n\\é' * 80  # 400 raw bytes, 960 once escaped
    scannables = [StringScannable(url=f"file{i}", content=content) for i in range(3)]
    assert sum(s.utf8_encoded_size for s in scannables) < budget
    scan_mock.side_effect = _clean_multi_scan_result

    _scanner_with_payload_budget(client, monkeypatch, budget).scan(
        scannables, scanner_ui=Mock()
    )

    sent = [call.args[0] for call in scan_mock.call_args_list]
    assert sum(len(documents) for documents in sent) == 3
    assert len(sent) > 1
    for documents in sent:
        assert len(json.dumps(documents)) <= budget


@patch("pygitguardian.GGClient.multi_content_scan")
def test_document_too_big_for_any_payload_is_skipped(
    scan_mock: Mock, client: GGClient, monkeypatch: pytest.MonkeyPatch
):
    """
    GIVEN a document whose JSON encoding exceeds the payload budget on its own,
    following a document that fits
    WHEN SecretScanner.scan() is called on them
    THEN the oversized document is skipped with a message
    AND no empty request is sent
    """
    budget = 2000
    small = StringScannable(url="small", content="hello")
    oversized = StringScannable(url="oversized", content="\x01" * 500)
    assert oversized.utf8_encoded_size < budget
    scan_mock.side_effect = _clean_multi_scan_result
    scanner_ui = Mock(spec=ScannerUI)

    _scanner_with_payload_budget(client, monkeypatch, budget).scan(
        [small, oversized], scanner_ui=scanner_ui
    )

    sent = [call.args[0] for call in scan_mock.call_args_list]
    assert [[d["filename"] for d in documents] for documents in sent] == [["small"]]
    scanner_ui.on_skipped.assert_called_once_with(oversized, ANY)
    assert "payload" in scanner_ui.on_skipped.call_args.args[1]
