import pytest
from pydantic import ValidationError

from common.envelope import empty_raw_data
from modules.behavior.raw_data import validate_behavior_raw_data


def test_behavior_template_matches_model():
    raw_data = empty_raw_data("behavior")
    validated = validate_behavior_raw_data(raw_data)

    assert validated == raw_data
    assert set(validated) == {
        "status_code",
        "response_time_seconds",
        "https_enabled",
        "redirect_count",
        "redirect_chain",
        "content_type",
        "page_title",
        "security_headers",
    }


def test_valid_behavior_data_is_preserved():
    raw_data = {
        "status_code": 200,
        "response_time_seconds": 0.42,
        "https_enabled": True,
        "redirect_count": 1,
        "redirect_chain": [
            {
                "from": "https://example.org/old",
                "status_code": 301,
                "to": "https://example.org/new",
            }
        ],
        "content_type": "text/html; charset=utf-8",
        "page_title": "Example",
        "security_headers": {
            "hsts": "max-age=31536000",
            "csp": "default-src 'self'",
        },
    }

    validated = validate_behavior_raw_data(raw_data)

    assert validated == raw_data
    assert validated["redirect_chain"][0]["from"] == "https://example.org/old"
    assert validated["redirect_chain"][0]["to"] == "https://example.org/new"


@pytest.mark.parametrize("status_code", [99, 600, -1])
def test_rejects_invalid_http_status_code(status_code):
    raw_data = empty_raw_data("behavior")
    raw_data["status_code"] = status_code

    with pytest.raises(ValidationError):
        validate_behavior_raw_data(raw_data)


def test_rejects_negative_response_time():
    raw_data = empty_raw_data("behavior")
    raw_data["response_time_seconds"] = -0.1

    with pytest.raises(ValidationError):
        validate_behavior_raw_data(raw_data)


@pytest.mark.parametrize(
    "response_time",
    [float("nan"), float("inf"), float("-inf")],
    ids=["nan", "positive-infinity", "negative-infinity"],
)
def test_rejects_non_finite_response_time(response_time):
    raw_data = empty_raw_data("behavior")
    raw_data["response_time_seconds"] = response_time

    with pytest.raises(ValidationError, ):
        validate_behavior_raw_data(raw_data)


def test_rejects_negative_redirect_count():
    raw_data = empty_raw_data("behavior")
    raw_data["redirect_count"] = -1

    with pytest.raises(ValidationError):
        validate_behavior_raw_data(raw_data)


def test_rejects_invalid_redirect_status_code():
    raw_data = empty_raw_data("behavior")
    raw_data["redirect_chain"] = [
        {
            "from": "https://example.org/old",
            "status_code": 700,
            "to": "https://example.org/new",
        }
    ]

    with pytest.raises(ValidationError):
        validate_behavior_raw_data(raw_data)


def test_rejects_unknown_top_level_field():
    raw_data = empty_raw_data("behavior")
    raw_data["unexpected"] = "not allowed"

    with pytest.raises(ValidationError):
        validate_behavior_raw_data(raw_data)


def test_rejects_unknown_security_header_field():
    raw_data = empty_raw_data("behavior")
    raw_data["security_headers"]["x_custom"] = "value"

    with pytest.raises(ValidationError):
        validate_behavior_raw_data(raw_data)
