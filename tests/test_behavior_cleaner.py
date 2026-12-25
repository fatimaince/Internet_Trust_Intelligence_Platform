from copy import deepcopy

import pytest
from pydantic import ValidationError

from common.envelope import empty_raw_data
from modules.behavior.cleaner import clean_behavior_raw_data


@pytest.fixture
def raw_data():
    data = empty_raw_data("behavior")

    data.update({
        "status_code": 200,
        "response_time_seconds": 0.42,
        "https_enabled": True,
        "content_type": " text/html ",
        "page_title": "  Example Website  ",
        "security_headers": {
            "hsts": " max-age=31536000 ",
            "csp": " default-src 'self' "
        },
        "redirect_count": 1,
        "redirect_chain": [
            {
                "from": " https://example.com/old ",
                "status_code": 301,
                "to": " https://example.com/new "
            }
        ]
    })

    return data


def test_clean_text_fields(raw_data):
    result = clean_behavior_raw_data(raw_data)

    assert result["content_type"] == "text/html"
    assert result["page_title"] == "Example Website"


def test_clean_security_headers(raw_data):
    result = clean_behavior_raw_data(raw_data)

    assert result["security_headers"]["hsts"] == "max-age=31536000"
    assert result["security_headers"]["csp"] == "default-src 'self'"


def test_clean_redirect_urls(raw_data):
    result = clean_behavior_raw_data(raw_data)

    redirect = result["redirect_chain"][0]

    assert redirect["from"] == "https://example.com/old"
    assert redirect["to"] == "https://example.com/new"


def test_empty_text_becomes_none(raw_data):
    raw_data["page_title"] = "   "
    raw_data["content_type"] = ""

    result = clean_behavior_raw_data(raw_data)

    assert result["page_title"] is None
    assert result["content_type"] is None


def test_original_data_is_not_modified(raw_data):
    original = deepcopy(raw_data)

    clean_behavior_raw_data(raw_data)

    assert raw_data == original


def test_cleaning_is_idempotent(raw_data):
    first_result = clean_behavior_raw_data(raw_data)
    second_result = clean_behavior_raw_data(first_result)

    assert first_result == second_result


def test_invalid_status_code_is_rejected(raw_data):
    raw_data["status_code"] = 700

    with pytest.raises(ValidationError):
        clean_behavior_raw_data(raw_data)


def test_unknown_field_is_rejected(raw_data):
    raw_data["unexpected_field"] = "value"

    with pytest.raises(ValidationError):
        clean_behavior_raw_data(raw_data)
        