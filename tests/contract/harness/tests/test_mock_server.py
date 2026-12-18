"""Tests of the contract test mock server itself (no ggshield involved)."""

import json
import re
import time
from pathlib import Path

import pytest
import requests
import yaml

from tests.contract.harness import api_calls, text
from tests.contract.harness.api_calls import Call, Request, Response
from tests.contract.harness.mock_server import (
    MockServer,
    RecordMockServer,
    ReplayMockServer,
)
from tests.contract.harness.placeholders import Placeholders


def _scan_call() -> Call:
    # How api_calls.yaml stores a request mentioning a sandbox path
    return Call(
        request=Request(
            method="POST",
            uri="/v1/multiscan",
            body=json.dumps([{"filename": "{{work}}/a.py", "document": "x"}]),
        ),
        response=Response(status=200, body="[]"),
    )


def _post_real_path(mock: MockServer, work: Path) -> requests.Response:
    body = json.dumps([{"filename": f"{work}/a.py", "document": "x"}])
    return requests.post(f"{mock.url}/exposed/v1/multiscan", data=body, timeout=10)


def test_request_without_normalization_does_not_match(tmp_path: Path) -> None:
    """
    GIVEN a recorded call whose request body holds a {{work}} placeholder
    WHEN the command sends it with the real sandbox path, without collapsing
    placeholders (the match with them is tested through run(), test_runner.py)
    THEN the request is reported as not in api_calls.yaml
    """
    with ReplayMockServer([_scan_call()]) as mock:
        response = _post_real_path(mock, tmp_path)

    assert response.status_code == 404
    assert len(mock.errors) == 1
    assert len(mock.unused()) == 1


def test_unmatched_request_shows_diff_with_closest_entry(tmp_path: Path) -> None:
    """
    GIVEN a recorded scan call for {{work}}/a.py
    WHEN the command scans {{work}}/b.py instead, with a different query
    THEN the error shows the differing query parameter and a body diff
    """
    with ReplayMockServer([_scan_call()]) as mock:
        mock.normalize = Placeholders({"work": str(tmp_path)}).collapse
        body = json.dumps([{"filename": f"{tmp_path}/b.py", "document": "x"}])
        requests.post(
            f"{mock.url}/exposed/v1/multiscan?all_secrets=True", data=body, timeout=10
        )

    assert len(mock.errors) == 1
    error = mock.errors[0]
    assert "Closest entry in api_calls.yaml (same method and path)" in error
    assert "query parameter 'all_secrets': recorded None, actual ['True']" in error
    assert '-    "filename": "{{work}}/a.py"' in error
    assert '+    "filename": "{{work}}/b.py"' in error


def _health_call(headers: dict) -> Call:
    return Call(
        request=Request(method="GET", uri="/v1/health", headers=headers),
        response=Response(status=200, body='{"detail": "ok"}'),
    )


def _get_health(mock: MockServer, headers: dict) -> requests.Response:
    mock.normalize = Placeholders({"api_key": "the-fake-key"}).collapse
    return requests.get(f"{mock.url}/exposed/v1/health", headers=headers, timeout=10)


def test_listed_headers_are_checked() -> None:
    """
    GIVEN a recorded call checking Authorization exactly and User-Agent presence
    WHEN the request sends both, with another User-Agent value and extra headers
    THEN it matches without error
    """
    entry = _health_call({"Authorization": "Token {{api_key}}", "User-Agent": "*"})
    with ReplayMockServer([entry]) as mock:
        response = _get_health(
            mock,
            {
                "Authorization": "Token the-fake-key",
                "User-Agent": "something-else/1.0",
                "X-Not-Listed": "ignored",
            },
        )

    assert response.status_code == 200
    assert mock.errors == []


def test_missing_and_wrong_headers_are_reported() -> None:
    """
    GIVEN the same recorded call, plus a header the request never sends
    WHEN the request sends a wrong Authorization value
    THEN both problems are reported, and the request is still answered
    """
    entry = _health_call(
        {"Authorization": "Token {{api_key}}", "GGShield-Command-Id": "*"}
    )
    with ReplayMockServer([entry]) as mock:
        response = _get_health(mock, {"Authorization": "Bearer something"})

    assert response.status_code == 200
    assert mock.errors == [
        "GET /v1/health: header Authorization: recorded 'Token {{api_key}}',"
        " actual 'Bearer something'",
        "GET /v1/health: header GGShield-Command-Id missing",
    ]


def test_unreachable_real_api_is_reported_and_not_recorded() -> None:
    """
    GIVEN a recording proxy whose real API cannot be reached
    WHEN the command sends a request
    THEN it gets a 502, nothing is recorded, and the failure is listed
    """
    with RecordMockServer("http://localhost:1", "real-key") as mock:
        response = requests.get(f"{mock.url}/exposed/v1/health", timeout=10)

    assert response.status_code == 502
    assert mock.recorded == []
    assert len(mock.failed) == 1
    assert mock.failed[0].startswith("GET /v1/health: ")


def test_header_recorded_as_null_must_not_be_sent() -> None:
    """
    GIVEN a recorded call whose GGShield-Machine-Hostname is null
    WHEN the request sends that header
    THEN it is reported as a header that must not be sent
    """
    with ReplayMockServer([_health_call({"GGShield-Machine-Hostname": None})]) as mock:
        _get_health(mock, {})
    assert mock.errors == []

    with ReplayMockServer([_health_call({"GGShield-Machine-Hostname": None})]) as mock:
        _get_health(mock, {"GGShield-Machine-Hostname": "my-laptop"})
    assert mock.errors == [
        "GET /v1/health: header GGShield-Machine-Hostname: must not be sent,"
        " actual 'my-laptop'"
    ]


def test_request_without_exposed_prefix_is_reported() -> None:
    """
    GIVEN a recorded health call
    WHEN the request is sent without the /exposed prefix (ggshield always
    sends it to a localhost instance)
    THEN it is answered 404 and reported, and the call stays unused
    """
    with ReplayMockServer([_health_call({})]) as mock:
        response = requests.get(f"{mock.url}/v1/health", timeout=10)

    assert response.status_code == 404
    assert mock.errors == [
        "GET /v1/health: request without the /exposed prefix: ggshield treats"
        " localhost as self-hosted, so every API request must start with /exposed"
    ]
    assert len(mock.unused()) == 1


def _discovery_call() -> Call:
    return Call(
        request=Request(
            method="POST",
            uri="/v1/agent-activity/discovery",
            body=json.dumps({"discovery_duration": 0.0, "agents": []}),
        ),
        response=Response(status=200, body="{}"),
    )


def test_request_field_of_request_json_matches_any_value() -> None:
    """
    GIVEN a recorded discovery call with the fixed duration of scrub.yaml
    WHEN the command sends the discovery with the duration of its own run
    THEN the request matches
    """
    with ReplayMockServer([_discovery_call()]) as mock:
        body = json.dumps({"discovery_duration": 0.0386, "agents": []})
        requests.post(
            f"{mock.url}/exposed/v1/agent-activity/discovery", data=body, timeout=10
        )

    assert mock.errors == []
    assert mock.unused() == []


def test_request_field_of_request_json_is_not_added() -> None:
    """
    GIVEN the same recorded discovery call
    WHEN the command sends the discovery without a duration
    THEN the request does not match
    """
    with ReplayMockServer([_discovery_call()]) as mock:
        body = json.dumps({"agents": []})
        requests.post(
            f"{mock.url}/exposed/v1/agent-activity/discovery", data=body, timeout=10
        )

    assert len(mock.errors) == 1
    assert len(mock.unused()) == 1


def test_request_field_of_request_json_of_another_type_is_kept() -> None:
    """
    GIVEN the same recorded discovery call
    WHEN the command sends the duration as a string
    THEN the request does not match
    """
    with ReplayMockServer([_discovery_call()]) as mock:
        body = json.dumps({"discovery_duration": "38ms", "agents": []})
        requests.post(
            f"{mock.url}/exposed/v1/agent-activity/discovery", data=body, timeout=10
        )

    assert len(mock.errors) == 1
    assert len(mock.unused()) == 1


def test_recorded_answer_gets_placeholders(tmp_path: Path) -> None:
    """
    GIVEN a real API whose answer holds a sandbox path
    WHEN the request is recorded with --record-api
    THEN the command gets the real path, and the recorded answer {{work}}
    """
    answer = json.dumps({"project": f"{tmp_path}/proj"})
    real_call = Call(
        request=Request(method="GET", uri="/v1/health"),
        response=Response(status=200, body=answer),
    )
    with ReplayMockServer([real_call]) as real_api:
        with RecordMockServer(f"{real_api.url}/exposed", "real-key") as mock:
            mock.normalize = Placeholders({"work": str(tmp_path)}).collapse
            response = requests.get(f"{mock.url}/exposed/v1/health", timeout=10)

    assert response.json() == {"project": f"{tmp_path}/proj"}
    assert [call.response.body for call in mock.recorded] == [
        json.dumps({"project": "{{work}}/proj"})
    ]


def test_replayed_answer_gets_real_values() -> None:
    """
    GIVEN a recorded answer holding {{work}}
    WHEN the request is replayed, with a Windows path for {{work}}
    THEN the command gets the path, escaped in the JSON answer
    """
    work = "C:\\Users\\me\\work"
    call = Call(
        request=Request(method="GET", uri="/v1/health"),
        response=Response(status=200, body='{"project": "{{work}}\\\\proj"}'),
    )
    with ReplayMockServer([call]) as mock:
        mock.expand = Placeholders({"work": work}).expand
        response = requests.get(f"{mock.url}/exposed/v1/health", timeout=10)

    assert response.json() == {"project": f"{work}\\proj"}


def _two_documents_call(status: int, answer: str) -> Call:
    documents = [
        {"filename": "a", "document": "one"},
        {"filename": "b", "document": "two"},
    ]
    return Call(
        request=Request(method="POST", uri="/v1/multiscan", body=json.dumps(documents)),
        response=Response(status=status, body=answer),
    )


def test_replayed_scan_answer_follows_the_order_of_the_request() -> None:
    """
    GIVEN a recorded scan of the documents a and b, with one result for each
    WHEN the command sends b, then a
    THEN the request matches, and the command gets the result of b, then of a
    """
    answer = json.dumps([{"policy_break_count": 1}, {"policy_break_count": 0}])
    with ReplayMockServer([_two_documents_call(200, answer)]) as mock:
        body = json.dumps(
            [
                {"filename": "b", "document": "two"},
                {"filename": "a", "document": "one"},
            ]
        )
        response = requests.post(
            f"{mock.url}/exposed/v1/multiscan", data=body, timeout=10
        )

    assert mock.errors == []
    assert mock.unused() == []
    assert response.json() == [{"policy_break_count": 0}, {"policy_break_count": 1}]


def test_replayed_scan_error_is_kept() -> None:
    """
    GIVEN a recorded scan of the documents a and b, answered with an error
    WHEN the command sends b, then a
    THEN the command gets the recorded error
    """
    answer = json.dumps({"detail": "Quota limit reached."})
    with ReplayMockServer([_two_documents_call(403, answer)]) as mock:
        body = json.dumps(
            [
                {"filename": "b", "document": "two"},
                {"filename": "a", "document": "one"},
            ]
        )
        response = requests.post(
            f"{mock.url}/exposed/v1/multiscan", data=body, timeout=10
        )

    assert mock.errors == []
    assert response.status_code == 403
    assert response.json() == {"detail": "Quota limit reached."}


@pytest.mark.parametrize("is_windows", [True, False])
def test_scan_paths_with_backslashes_match_on_windows_only(
    monkeypatch: pytest.MonkeyPatch, is_windows: bool
) -> None:
    """
    GIVEN a recorded scan of {{work}}/a and {{work}}/b (on Linux or macOS)
    WHEN the command sends {{work}}\\b, then {{work}}\\a, as Windows does
    THEN on Windows the request matches and the results follow its order, and
    elsewhere it is reported
    """
    monkeypatch.setattr(text, "IS_WINDOWS", is_windows)
    recorded = [
        {"filename": "{{work}}/a", "document": "one"},
        {"filename": "{{work}}/b", "document": "two"},
    ]
    answer = json.dumps([{"policy_break_count": 1}, {"policy_break_count": 0}])
    call = Call(
        request=Request(method="POST", uri="/v1/multiscan", body=json.dumps(recorded)),
        response=Response(status=200, body=answer),
    )
    with ReplayMockServer([call]) as mock:
        body = json.dumps(
            [
                {"filename": "{{work}}\\b", "document": "two"},
                {"filename": "{{work}}\\a", "document": "one"},
            ]
        )
        response = requests.post(
            f"{mock.url}/exposed/v1/multiscan", data=body, timeout=10
        )

    if is_windows:
        assert mock.errors == []
        assert response.json() == [
            {"policy_break_count": 0},
            {"policy_break_count": 1},
        ]
    else:
        assert len(mock.errors) == 1


def test_delayed_answer_reaches_the_client_timeout() -> None:
    """
    GIVEN a recorded answer with a delay of 2 seconds
    WHEN the client gives up after 0.5 seconds
    THEN it gets a read timeout, the call counts as made, and the mock stops
      without waiting for the delay
    """
    call = Call(
        request=Request(method="GET", uri="/v1/health"),
        response=Response(status=200, body="{}", delay=2),
    )
    start = time.monotonic()
    with ReplayMockServer([call]) as mock:
        with pytest.raises(requests.ReadTimeout):
            requests.get(f"{mock.url}/exposed/v1/health", timeout=0.5)

    assert mock.unused() == []
    assert mock.errors == []
    assert time.monotonic() - start < 2


def test_delay_is_loaded_and_saved(tmp_path: Path) -> None:
    """
    GIVEN an api_calls.yaml with a delay on one answer
    WHEN it is loaded and saved again
    THEN the delay is kept, and an answer without one gets none
    """
    path = tmp_path / "api_calls.yaml"
    path.write_text(
        "calls:\n"
        "- request: {method: GET, uri: /v1/health}\n"
        "  response: {status: 200, body: '{}', delay: 3}\n"
        "- request: {method: GET, uri: /v1/quota}\n"
        "  response: {status: 200, body: '{}'}\n"
    )

    calls = api_calls.load(path)
    api_calls.save(path, calls)

    assert [call.response.delay for call in api_calls.load(path)] == [3.0, 0.0]
    saved = yaml.safe_load(path.read_text())["calls"]
    assert [call["response"].get("delay") for call in saved] == [3, None]


@pytest.mark.parametrize("delay", [-1, "3s", True])
def test_invalid_delay_is_reported_with_the_file(tmp_path: Path, delay) -> None:
    """
    GIVEN an api_calls.yaml with a negative delay, a text, or a boolean
    WHEN it is loaded
    THEN the error names the file, the call and the value
    """
    path = tmp_path / "api_calls.yaml"
    path.write_text(
        "calls:\n"
        "- request: {method: GET, uri: /v1/health}\n"
        f"  response: {{status: 200, delay: {json.dumps(delay)}}}\n"
    )

    message = re.escape(f"{path}: call 0: `delay` must be a number")
    with pytest.raises(ValueError, match=message):
        api_calls.load(path)


def test_request_sent_again_after_a_delayed_answer_is_reported() -> None:
    """
    GIVEN a recorded answer with a delay of 1 second
    WHEN the client gives up after 0.3 seconds and sends the request again
    THEN the second request is reported as not in api_calls.yaml
    """
    call = Call(
        request=Request(method="GET", uri="/v1/health"),
        response=Response(status=200, body="{}", delay=1),
    )
    with ReplayMockServer([call]) as mock:
        with pytest.raises(requests.ReadTimeout):
            requests.get(f"{mock.url}/exposed/v1/health", timeout=0.3)
        requests.get(f"{mock.url}/exposed/v1/health", timeout=10)

    assert len(mock.errors) == 1
    assert mock.errors[0].startswith("Request not in api_calls.yaml")
