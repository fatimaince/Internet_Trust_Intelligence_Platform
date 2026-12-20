
"""Domain hedeflerini normalleştirme ve doğrulama testleri."""

import pytest

from modules.domain.targets import (
    InvalidDomainError,
    normalize_domain,
    validate_domain,
    parse_target,
    normalize_many,
    dns_record_name,
)


# --------------------------------------------------
# Domain normalizasyonu
# --------------------------------------------------

@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.com", "example.com"),
        ("EXAMPLE.COM", "example.com"),
        ("example.com.", "example.com"),
        ("www.example.com", "www.example.com"),
        ("https://www.example.com/path", "www.example.com"),
        ("http://example.com", "example.com"),
        ("https://example.com:8080/path", "example.com"),
        ("example.com:8080/path", "example.com"),
        ("örnek.com", "xn--rnek-4qa.com"),
        ("İSTANBUL.com", "istanbul.com"),
    ],
)
def test_normalize_domain(value, expected):
    assert normalize_domain(value) == expected


# --------------------------------------------------
# Geçersiz domainler
# --------------------------------------------------

@pytest.mark.parametrize(
    "value",
    [
        "",
        " ",
        "localhost",
        "example.local",
        "127.0.0.1",
        "192.168.1.1",
        "example..com",
        "-example.com",
        "example-.com",
        "_dmarc.example.com",
        "example.com/path with spaces",
        "ftp://example.com",
        "javascript:alert(1)",
        "https://user:pass@example.com",
        "https://example.com:0",
        "https://example.com:99999",
        "example.com:abc",
        "example.com\\path",
    ],
)
def test_rejects_invalid_domains(value):
    with pytest.raises(InvalidDomainError):
        normalize_domain(value)


# --------------------------------------------------
# Domain doğrulama
# --------------------------------------------------

@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.com", True),
        ("invalid domain", False),
        ("localhost", False),
        ("127.0.0.1", False),
    ],
)
def test_validate_domain(value, expected):
    assert validate_domain(value) is expected


# --------------------------------------------------
# Hedef ayrıştırma
# --------------------------------------------------

def test_parse_target_regular_domain():
    result = parse_target("https://www.example.com/path")

    assert result.original == "https://www.example.com/path"
    assert result.hostname == "www.example.com"
    assert result.unicode_hostname == "www.example.com"
    assert result.is_idn is False


def test_parse_target_idn_domain():
    result = parse_target("örnek.com")

    assert result.is_idn is True
    assert result.hostname == "xn--rnek-4qa.com"
    assert result.unicode_hostname == "örnek.com"


# --------------------------------------------------
# Birden fazla domain işleme
# --------------------------------------------------

def test_normalize_many():
    values = [
        "example.com",
        "EXAMPLE.COM",
        "google.com",
        "invalid domain",
    ]

    valid, errors = normalize_many(values)

    assert valid == ["example.com", "google.com"]
    assert len(errors) == 1


def test_normalize_many_empty():
    valid, errors = normalize_many([])

    assert valid == []
    assert errors == []


# --------------------------------------------------
# DNS kayıt adı üretme
# --------------------------------------------------

@pytest.mark.parametrize(
    ("kind", "selector", "expected"),
    [
        ("dmarc", None, "_dmarc.example.com"),
        ("mta-sts", None, "_mta-sts.example.com"),
        ("tls-rpt", None, "_smtp._tls.example.com"),
        ("dkim", "google", "google._domainkey.example.com"),
        ("dkim", "mail.google", "mail.google._domainkey.example.com"),
    ],
)
def test_dns_record_name(kind, selector, expected):
    assert dns_record_name(
        kind,
        "example.com",
        selector=selector,
    ) == expected


@pytest.mark.parametrize(
    ("kind", "selector"),
    [
        ("unknown", None),
        ("dkim", "invalid selector"),
        ("dmarc", "google"),
    ],
)
def test_dns_record_name_rejects_invalid_input(kind, selector):
    with pytest.raises(ValueError):
        dns_record_name(
            kind,
            "example.com",
            selector=selector,
        )
