import pytest
from click import UsageError

from ggshield.core.url_utils import (
    api_to_dashboard_url,
    dashboard_to_api_url,
    is_saas_netloc,
    urljoin,
    validate_instance_url,
)


@pytest.mark.parametrize(
    ["api_url", "dashboard_url"],
    [
        ["https://api.gitguardian.com", "https://dashboard.gitguardian.com"],
        ["https://api.gitguardian.com/", "https://dashboard.gitguardian.com"],
        ["https://api.gitguardian.com/v1", "https://dashboard.gitguardian.com"],
        [
            "https://api.gitguardian.com/?foo=bar",
            "https://dashboard.gitguardian.com?foo=bar",
        ],
        # Self-hosted instance deployed under a gitguardian domain: it is NOT
        # SaaS, so /exposed is stripped instead of being rejected as a path.
        [
            "https://selfhosted.gitguardian.tech/exposed",
            "https://selfhosted.gitguardian.tech",
        ],
        # Prefixed SaaS host (api-<id>): host swap, no /exposed.
        [
            "https://api-1234.example.gitguardian.tech",
            "https://dashboard-1234.example.gitguardian.tech",
        ],
        ["https://example.com/exposed", "https://example.com"],
        ["https://example.com/exposed/", "https://example.com"],
        [
            "https://example.com/exposed/?foo=bar",
            "https://example.com?foo=bar",
        ],
        [
            "https://example.com/toto/exposed/?foo=bar",
            "https://example.com/toto?foo=bar",
        ],
        [
            "https://example.com/exposed/v1/?foo=bar",
            "https://example.com?foo=bar",
        ],
    ],
)
def test_api_to_dashboard_url(api_url, dashboard_url):
    assert api_to_dashboard_url(api_url) == dashboard_url


@pytest.mark.parametrize(
    ["dashboard_url", "api_url"],
    [
        ["https://dashboard.gitguardian.com", "https://api.gitguardian.com"],
        ["https://dashboard.gitguardian.com/", "https://api.gitguardian.com"],
        [
            "https://dashboard.gitguardian.com/?foo=bar",
            "https://api.gitguardian.com?foo=bar",
        ],
        # Self-hosted instance deployed under a gitguardian domain: it is NOT
        # SaaS, so /exposed is appended instead of swapping the host.
        [
            "https://selfhosted.gitguardian.tech",
            "https://selfhosted.gitguardian.tech/exposed",
        ],
        # Prefixed SaaS host (dashboard-<id>): host swap, no /exposed.
        [
            "https://dashboard-1234.example.gitguardian.tech",
            "https://api-1234.example.gitguardian.tech",
        ],
        ["https://example.com/", "https://example.com/exposed"],
        ["https://example.com/", "https://example.com/exposed"],
        [
            "https://example.com/?foo=bar",
            "https://example.com/exposed?foo=bar",
        ],
        [
            "https://example.com/toto?foo=bar",
            "https://example.com/toto/exposed?foo=bar",
        ],
    ],
)
def test_dashboard_to_api_url(dashboard_url, api_url):
    assert dashboard_to_api_url(dashboard_url) == api_url


@pytest.mark.parametrize(
    "api_url",
    ["https://api.gitguardian.com/exposed", "https://api.gitguardian.com/toto"],
)
def test_unexpected_path_api_url(api_url):
    with pytest.raises(UsageError, match="got an unexpected path"):
        api_to_dashboard_url(api_url)


@pytest.mark.parametrize(
    "dashboard_url",
    [
        "https://dashboard.gitguardian.com/exposed",
        "https://dashboard.gitguardian.com/toto",
    ],
)
def test_unexpected_path_dashboard_url(dashboard_url):
    with pytest.raises(UsageError, match="got an unexpected path"):
        api_to_dashboard_url(dashboard_url)


@pytest.mark.parametrize(
    ["netloc", "expected"],
    [
        # Bare dashboard/api hosts under a gitguardian domain are SaaS.
        ("dashboard.gitguardian.com", True),
        ("api.gitguardian.com", True),
        ("dashboard.staging.gitguardian.tech", True),
        # Prefixed dashboard-<id>/api-<id> first labels are SaaS too.
        ("dashboard-1234.example.gitguardian.tech", True),
        ("api-1234.example.gitguardian.tech", True),
        # Self-hosted instance under a gitguardian domain is NOT SaaS.
        ("selfhosted.gitguardian.tech", False),
        # "dashboard" must be a whole label, not a prefix of a longer word.
        ("dashboarding.gitguardian.tech", False),
        # Hosts outside the gitguardian domains are never SaaS.
        ("dashboard.example.com", False),
        ("example.com", False),
    ],
)
def test_is_saas_netloc(netloc, expected):
    assert is_saas_netloc(netloc) is expected


def test_urljoin_empty_base_raises_value_error():
    """
    GIVEN an empty base URL
    WHEN urljoin() is called
    THEN a ValueError is raised (not an IndexError)
    """
    with pytest.raises(ValueError, match="Base URL cannot be empty"):
        urljoin("", "path")


def test_urljoin_empty_segment_is_skipped():
    """
    GIVEN a urljoin call with an empty path segment
    WHEN urljoin() is called
    THEN the empty segment is skipped (not an IndexError)
    """
    assert urljoin("http://example.com", "", "path") == "http://example.com/path"


def test_saas_url_swap_only_replaces_leading_label():
    """
    GIVEN a prefixed SaaS host whose suffix also contains 'api' or 'dashboard'
    WHEN converting between dashboard and API URLs
    THEN only the leading label is replaced
    """
    api_url = "https://api-rapid.gitguardian.com"
    dashboard_url = "https://dashboard-rapid.gitguardian.com"
    assert api_to_dashboard_url(api_url) == dashboard_url
    assert dashboard_to_api_url(dashboard_url) == api_url

    api_url = "https://api-mydashboard.gitguardian.com"
    dashboard_url = "https://dashboard-mydashboard.gitguardian.com"
    assert api_to_dashboard_url(api_url) == dashboard_url
    assert dashboard_to_api_url(dashboard_url) == api_url


def test_saas_url_already_converted_is_unchanged():
    """
    GIVEN a prefixed SaaS host which is already in the target form
    WHEN converting between dashboard and API URLs
    THEN the host is not changed
    """
    dashboard_url = "https://dashboard-rapid.gitguardian.com"
    assert api_to_dashboard_url(dashboard_url) == dashboard_url

    api_url = "https://api-mydashboard.gitguardian.com"
    assert dashboard_to_api_url(api_url) == api_url


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1"])
def test_http_is_allowed_for_loopback_hosts(host):
    """
    GIVEN a plain HTTP URL to a loopback host, with or without a port
    WHEN it is converted or validated
    THEN it is accepted
    """
    assert api_to_dashboard_url(f"http://{host}/exposed") == f"http://{host}"
    assert api_to_dashboard_url(f"http://{host}:8000/exposed") == f"http://{host}:8000"
    assert dashboard_to_api_url(f"http://{host}:8000") == f"http://{host}:8000/exposed"


@pytest.mark.parametrize(
    "netloc",
    [
        "example.com",
        "127.0.0.1.example.com",
        "127.0.0.1@example.com",
        "localhost.example.com",
        "localhost:80@example.com",
    ],
)
def test_http_is_rejected_for_other_hosts(netloc):
    """
    GIVEN a plain HTTP URL to a host which is not a loopback host
    WHEN it is converted or validated
    THEN it is rejected, even if the URL starts like a loopback one
    """
    with pytest.raises(UsageError, match="expected HTTPS"):
        api_to_dashboard_url(f"http://{netloc}/exposed")
    with pytest.raises(UsageError, match="expected HTTPS"):
        validate_instance_url(f"http://{netloc}")
