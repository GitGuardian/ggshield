"""Tests of the api_calls.yaml format: saving (no ggshield involved)."""

import json
from pathlib import Path

from tests.contract.harness import api_calls
from tests.contract.harness.api_calls import Call, Request, Response


def _call(method: str, uri: str, headers=None) -> Call:
    return Call(
        request=Request(method=method, uri=uri, headers=headers or {}),
        response=Response(status=200),
    )


def test_saved_calls_are_sorted(tmp_path: Path) -> None:
    """
    GIVEN calls recorded in the order parallel threads made them
    WHEN api_calls.yaml is saved
    THEN they are sorted, so re-recording does not reshuffle the file
    """
    path = tmp_path / "api_calls.yaml"
    api_calls.save(
        path,
        [
            _call("POST", "/v1/multiscan"),
            _call("GET", "/v1/metadata"),
            _call("GET", "/v1/api_tokens/self"),
        ],
    )

    assert [i.request.uri for i in api_calls.load(path)] == [
        "/v1/api_tokens/self",
        "/v1/metadata",
        "/v1/multiscan",
    ]


def test_missing_file_means_no_call(tmp_path: Path) -> None:
    """
    GIVEN a test without api_calls.yaml
    WHEN its calls are loaded
    THEN there are none: any API call will fail the test
    """
    assert api_calls.load(tmp_path / "api_calls.yaml") == []


def test_requests_the_api_reads_alike_are_the_same_request() -> None:
    """
    GIVEN two requests that differ in the case of a boolean query parameter and in
    a null member of the body
    WHEN they are compared
    THEN they are the same request, and a different value is another request
    """
    recorded = Request(
        method="POST",
        uri="/v1/multiscan?all_secrets=True",
        body='[{"document": "text", "filename": "a", "location": null}]',
    )
    same = Request(
        method="POST",
        uri="/v1/multiscan?all_secrets=true",
        body='[{"document": "text", "filename": "a"}]',
    )
    other = Request(
        method="POST",
        uri="/v1/multiscan?all_secrets=false",
        body='[{"document": "text", "filename": "a"}]',
    )

    assert same.key() == recorded.key()
    assert other.key() != recorded.key()


def test_a_match_pattern_accepts_the_values_its_regex_matches() -> None:
    """
    GIVEN a recorded call whose JSON body has a `{{match:...}}` pattern
    WHEN requests are compared with it
    THEN one whose value the regex fully matches is the call, and one with another
    value, or with another member that differs, is not
    """
    recorded = Request(
        method="POST",
        uri="/v1/honeytokens",
        body='{"name": "{{match:ggshield-[A-Za-z0-9]{8}}}", "type": "AWS"}',
    )

    def request(name: str, type_: str = "AWS") -> Request:
        return Request(
            method="POST",
            uri="/v1/honeytokens",
            body=f'{{"name": "{name}", "type": "{type_}"}}',
        )

    assert recorded.matches(request("ggshield-aB3dE6gH"))
    assert not recorded.matches(request("ggshield-aB3dE6gH9"))
    assert not recorded.matches(request("other-aB3dE6gH"))
    assert not recorded.matches(request("ggshield-aB3dE6gH", "GCP"))


def test_a_mismatch_next_to_a_match_pattern_shows_only_the_real_difference() -> None:
    """
    GIVEN a recorded call with a `{{match:...}}` pattern, and a request whose
    value the pattern accepts but whose other member differs
    WHEN the mismatch is explained
    THEN the diff shows the differing member, not the accepted value
    """
    recorded = Request(
        method="POST",
        uri="/v1/honeytokens",
        body='{"name": "{{match:ggshield-.*}}", "type": "AWS"}',
    )
    actual = Request(
        method="POST",
        uri="/v1/honeytokens",
        body='{"name": "ggshield-xyz", "type": "GCP"}',
    )

    explanation = api_calls.explain_mismatch(actual, recorded)

    assert "GCP" in explanation
    assert "ggshield-xyz" not in explanation


def test_documents_of_a_scan_compare_in_any_order() -> None:
    """
    GIVEN scan requests to both scan endpoints, with two documents
    WHEN the same documents are sent in the other order
    THEN they are the same request, and another document is another request
    """
    first = {"document": "one", "filename": "a"}
    second = {"document": "two", "filename": "b"}
    other = {"document": "three", "filename": "c"}

    def multiscan(*documents):
        return Request(method="POST", uri="/v1/multiscan", body=json.dumps(documents))

    def create_incidents(*documents):
        body = {"source_uuid": "u", "documents": documents}
        return Request(
            method="POST", uri="/v1/scan/create-incidents", body=json.dumps(body)
        )

    for scan in (multiscan, create_incidents):
        assert scan(second, first).key() == scan(first, second).key()
        assert scan(first, other).key() != scan(first, second).key()


def test_list_body_of_another_endpoint_keeps_its_order() -> None:
    """
    GIVEN a request with a list body to an endpoint that is not a scan
    WHEN the same items are sent in the other order
    THEN it is another request
    """
    recorded = Request(method="POST", uri="/v1/other", body='["a", "b"]')
    reordered = Request(method="POST", uri="/v1/other", body='["b", "a"]')

    assert reordered.key() != recorded.key()
