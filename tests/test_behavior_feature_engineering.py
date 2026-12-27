import pytest

from common.envelope import empty_raw_data
from modules.behavior.feature_engineering import (
    engineer_behavior_features,
)


@pytest.fixture
def cleaned_data():
    data = empty_raw_data("behavior")

    data.update({
        "status_code": 200,
        "response_time_seconds": 0.42,
        "https_enabled": True,
        "redirect_count": 1,
        "redirect_chain": [
            {
                "from": "https://example.test/old",
                "status_code": 301,
                "to": "https://example.test/new",
            }
        ],
        "content_type": "text/html; charset=utf-8",
        "page_title": "Example Website",
        "security_headers": {
            "hsts": "max-age=31536000",
            "csp": "default-src 'self'",
        },
    })

    return data


def test_http_status_classification(cleaned_data):
    result = engineer_behavior_features(cleaned_data)

    assert result["http_status_class"] == "2xx"
    assert result["is_http_error"] is False


def test_http_error_classification(cleaned_data):
    cleaned_data["status_code"] = 404

    result = engineer_behavior_features(cleaned_data)

    assert result["http_status_class"] == "4xx"
    assert result["is_http_error"] is True


def test_html_content_detection(cleaned_data):
    result = engineer_behavior_features(cleaned_data)

    assert result["is_html_content"] is True
    assert result["has_page_title"] is True


def test_non_html_content_detection(cleaned_data):
    cleaned_data["content_type"] = "application/json"

    result = engineer_behavior_features(cleaned_data)

    assert result["is_html_content"] is False
    assert result["has_page_title"] is False


def test_security_header_features(cleaned_data):
    result = engineer_behavior_features(cleaned_data)

    assert result["has_hsts"] is True
    assert result["has_csp"] is True
    assert result["security_header_count"] == 2


def test_missing_security_headers(cleaned_data):
    cleaned_data["security_headers"] = {
        "hsts": None,
        "csp": None,
    }

    result = engineer_behavior_features(cleaned_data)

    assert result["has_hsts"] is False
    assert result["has_csp"] is False
    assert result["security_header_count"] == 0


@pytest.mark.parametrize(
    "https_enabled,hsts,expected",
    [
        (False, "max-age=31536000", False),
        (True, "max-age=0", False),
        (True, "includeSubDomains; max-age=31536000", True),
        (True, "max-age=" + "9" * 5000, True),
        (True, "max-age=invalid", False),
        (True, None, False),
    ],
)
def test_effective_hsts_requires_https_and_positive_max_age(
    cleaned_data, https_enabled, hsts, expected
):
    cleaned_data["https_enabled"] = https_enabled
    cleaned_data["security_headers"]["hsts"] = hsts

    result = engineer_behavior_features(cleaned_data)

    assert result["has_hsts"] is expected


def test_hsts_is_unknown_when_https_status_is_unknown(cleaned_data):
    cleaned_data["https_enabled"] = None

    result = engineer_behavior_features(cleaned_data)

    assert result["has_hsts"] is None
    assert result["security_header_count"] is None


def test_redirect_detection(cleaned_data):
    result = engineer_behavior_features(cleaned_data)

    assert result["has_redirects"] is True


def test_no_redirect(cleaned_data):
    cleaned_data["redirect_count"] = 0
    cleaned_data["redirect_chain"] = []

    result = engineer_behavior_features(cleaned_data)

    assert result["has_redirects"] is False


def test_https_feature(cleaned_data):
    result = engineer_behavior_features(cleaned_data)

    assert result["uses_https"] is True


def test_explanatory_values_are_available_for_analysis_basis(cleaned_data):
    result = engineer_behavior_features(cleaned_data)

    assert result["status_code"] == 200
    assert result["response_time_seconds"] == 0.42
    assert result["content_type"] == "text/html; charset=utf-8"
    assert result["page_title"] == "Example Website"
    assert result["hsts_header"] == "max-age=31536000"
    assert result["csp_header"] == "default-src 'self'"
    assert result["redirect_count"] == 1


def test_https_redirect_downgrade_feature(cleaned_data):
    cleaned_data["redirect_chain"] = [
        {
            "from": "https://example.test/",
            "status_code": 302,
            "to": "http://example.test/landing",
        }
    ]

    result = engineer_behavior_features(cleaned_data)

    assert result["has_https_downgrade"] is True


def test_https_redirect_downgrade_is_unknown_when_no_response_exists():
    result = engineer_behavior_features(empty_raw_data("behavior"))

    assert result["has_https_downgrade"] is None


def test_missing_http_response():
    data = empty_raw_data("behavior")

    result = engineer_behavior_features(data)

    assert result["http_status_class"] is None
    assert result["is_http_error"] is None
    assert result["has_hsts"] is None
    assert result["has_csp"] is None
    assert result["security_header_count"] is None
    assert result["has_redirects"] is None


def test_original_data_is_not_modified(cleaned_data):
    original = {
        **cleaned_data,
        "security_headers": cleaned_data["security_headers"].copy(),
    }

    engineer_behavior_features(cleaned_data)

    assert cleaned_data == original
