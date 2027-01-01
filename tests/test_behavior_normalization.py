from copy import deepcopy

import pytest

from common.envelope import empty_raw_data
from modules.behavior.cleaner import clean_behavior_raw_data
from modules.behavior.normalization import (
    BehaviorNormalizationError,
    BehaviorNormalizedData,
    normalize_behavior_data,
    normalize_http_url,
)


def _cleaned_with_redirect(source, destination):
    data = empty_raw_data("behavior")
    data.update(
        {
            "status_code": 200,
            "https_enabled": True,
            "redirect_count": 1,
            "redirect_chain": [
                {"from": source, "status_code": 302, "to": destination}
            ],
        }
    )
    return clean_behavior_raw_data(data)


def test_content_type_is_canonicalized_without_mutating_input():
    raw = empty_raw_data("behavior")
    raw["content_type"] = ' Text/HTML ; Charset="UTF-8" ; profile="x" '
    original = deepcopy(raw)

    normalized = normalize_behavior_data(raw)

    assert normalized.content_type is not None
    assert normalized.content_type.media_type == "text/html"
    assert normalized.content_type.parameters == {
        "charset": "utf-8",
        "profile": "x",
    }
    assert normalized.content_type.canonical == 'text/html; charset=utf-8; profile=x'
    assert raw == original


def test_missing_content_type_stays_missing():
    normalized = normalize_behavior_data(empty_raw_data("behavior"))

    assert normalized.content_type is None


@pytest.mark.parametrize(
    "response_time",
    [float("nan"), float("inf"), float("-inf")],
    ids=["nan", "positive-infinity", "negative-infinity"],
)
def test_normalized_model_rejects_non_finite_response_time(response_time):
    with pytest.raises(ValueError, ):
        BehaviorNormalizedData.model_validate(
            {
                "status_code": 200,
                "response_time_seconds": response_time,
                "https_enabled": True,
                "redirect_count": 0,
                "redirect_chain": [],
                "content_type": None,
                "page_title": None,
                "security_headers": {},
            }
        )


@pytest.mark.parametrize(
    "header,expected",
    [
        (" MAX-AGE=00031536000 ; includeSubDomains ", "31536000"),
        ("max-age=0000", "0"),
        ('max-age="00042"; includeSubDomains', "42"),
        ('max-age="0"', "0"),
        ('max-age="1"; MAX-age=2', None),
        ('max-age="10', None),
        ('extension="x;max-age=123;y"', None),
        (r'max-age="3\1"', "31"),
        ("max-age=" + "9" * 5000, "9" * 5000),
        ("max-age=invalid", None),
        ("max-age=1; max-age=2", None),
        (None, None),
    ],
)
def test_hsts_max_age_normalization(header, expected):
    raw = empty_raw_data("behavior")
    raw["security_headers"]["hsts"] = header

    normalized = normalize_behavior_data(raw)

    assert normalized.security_headers.hsts_max_age == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ("HTTPS://Example.COM:443", "https://example.com/"),
        ("http://Example.COM:80/a?b=1#part", "http://example.com/a?b=1#part"),
        ("https://bücher.example/path", "https://xn--bcher-kva.example/path"),
        ("https://[2001:0db8::1]:443/", "https://[2001:db8::1]/"),
        ("https://example.com:8443/path", "https://example.com:8443/path"),
    ],
)
def test_http_url_components_are_canonicalized_without_network_access(value, expected):
    assert normalize_http_url(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "/relative/path",
        "https:///missing-host",
        "ftp://example.test/",
        "https://user@example.test/",
        "https://example.test:invalid/",
        "https://example.test:0/",
        "https://example.test:65536/",
        "https://bad host.test/",
        "https://[invalid-ipv6]/",
    ],
)
def test_invalid_or_unsafe_redirect_url_is_rejected(value):
    with pytest.raises(BehaviorNormalizationError):
        normalize_http_url(value, field_name="redirect")


def test_redirect_chain_is_normalized_and_count_must_match():
    cleaned = _cleaned_with_redirect(
        "HTTPS://Example.COM:443/old",
        "https://example.com/new",
    )

    normalized = normalize_behavior_data(cleaned)

    assert normalized.redirect_chain[0].source_url == "https://example.com/old"
    assert normalized.redirect_chain[0].destination_url == "https://example.com/new"

    cleaned["redirect_count"] = 2
    with pytest.raises(BehaviorNormalizationError, match="eşleşmiyor"):
        normalize_behavior_data(cleaned)


@pytest.mark.parametrize(
    "source,destination",
    [
        ("https://example.test/", "/relative"),
        ("https://example.test/", "http://user@example.test/"),
        ("https://example.test/", "http://example.test:bad/"),
    ],
)
def test_invalid_redirect_chain_is_rejected_before_downgrade_analysis(
    source, destination
):
    cleaned = _cleaned_with_redirect(source, destination)

    with pytest.raises(BehaviorNormalizationError):
        normalize_behavior_data(cleaned)


def test_normalization_does_not_resolve_dns(monkeypatch):
    def fail_if_resolved(*args, **kwargs):
        raise AssertionError("normalization must not perform DNS resolution")

    monkeypatch.setattr("socket.getaddrinfo", fail_if_resolved)

    assert normalize_http_url("https://example.test/") == "https://example.test/"
