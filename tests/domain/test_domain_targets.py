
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


# --------------------------------------------------
# Ek hedef normalizasyonu ve hata durumları
# --------------------------------------------------

def test_normalize_domain_rejects_non_string():
    with pytest.raises(InvalidDomainError, match="metin biçiminde"):
        normalize_domain(None)


def test_normalize_domain_rejects_input_over_max_length():
    with pytest.raises(InvalidDomainError, match="uzunluğu aşıyor"):
        normalize_domain("a" * 2049)


def test_normalize_domain_rejects_control_character():
    with pytest.raises(InvalidDomainError, match="kontrol karakteri"):
        normalize_domain("exa\nmple.com")


def test_normalize_domain_rejects_missing_hostname():
    with pytest.raises(InvalidDomainError, match="domain adı bulunamadı"):
        normalize_domain("https://")


def test_normalize_domain_rejects_domain_over_max_length(monkeypatch):
    import modules.domain.targets as targets

    monkeypatch.setattr(
        targets,
        "_to_ascii",
        lambda hostname: "a" * 254,
    )

    with pytest.raises(InvalidDomainError, match="DNS sınırını"):
        normalize_domain("example.com")


def test_normalize_domain_rejects_invalid_label_after_ascii_conversion(
    monkeypatch,
):
    import modules.domain.targets as targets

    monkeypatch.setattr(
        targets,
        "_to_ascii",
        lambda hostname: "bad_label.com",
    )

    with pytest.raises(InvalidDomainError, match="etiketi geçersiz"):
        normalize_domain("example.com")


def test_normalize_domain_rejects_invalid_tld_after_ascii_conversion(
    monkeypatch,
):
    import modules.domain.targets as targets

    monkeypatch.setattr(
        targets,
        "_to_ascii",
        lambda hostname: "example.123",
    )

    with pytest.raises(InvalidDomainError, match="uzantısı geçersiz"):
        normalize_domain("example.com")


def test_normalize_domain_allows_special_use_when_requested():
    assert normalize_domain(
        "example.test",
        allow_special_use=True,
    ) == "example.test"


def test_validate_domain_supports_special_use_option():
    assert validate_domain(
        "example.test",
        allow_special_use=True,
    ) is True


# --------------------------------------------------
# IDNA yedek davranışları
# --------------------------------------------------

def test_to_ascii_uses_builtin_idna_fallback(monkeypatch):
    import modules.domain.targets as targets

    monkeypatch.setattr(targets, "idna", None)

    assert targets._to_ascii("örnek.com") == "xn--rnek-4qa.com"


def test_decode_punycode_uses_builtin_fallback(monkeypatch):
    import modules.domain.targets as targets

    monkeypatch.setattr(targets, "idna", None)

    assert targets._decode_punycode("xn--rnek-4qa") == "örnek"


def test_decode_punycode_fallback_rejects_invalid_label(monkeypatch):
    import modules.domain.targets as targets

    monkeypatch.setattr(targets, "idna", None)

    with pytest.raises(InvalidDomainError, match="Punycode etiketi"):
        targets._decode_punycode("xn--")


def test_to_unicode_returns_original_hostname_on_decode_error(monkeypatch):
    import modules.domain.targets as targets

    def raise_invalid_domain(_label):
        raise InvalidDomainError("invalid punycode")

    monkeypatch.setattr(
        targets,
        "_decode_punycode",
        raise_invalid_domain,
    )

    assert targets._to_unicode("xn--invalid.com") == "xn--invalid.com"


# --------------------------------------------------
# Public Suffix List extractor davranışları
# --------------------------------------------------

def test_get_registered_domain_returns_none_without_tldextract(monkeypatch):
    import modules.domain.targets as targets

    targets._get_tld_extractor.cache_clear()
    monkeypatch.setattr(targets, "tldextract", None)

    try:
        assert targets.get_registered_domain("example.com") is None
    finally:
        targets._get_tld_extractor.cache_clear()


def test_get_registered_domain_uses_registered_domain_fallback(monkeypatch):
    import modules.domain.targets as targets

    class FakeExtractor:
        def __call__(self, hostname):
            assert hostname == "sub.example.com"

            class Result:
                top_domain_under_public_suffix = None
                registered_domain = "example.com"

            return Result()

    monkeypatch.setattr(
        targets,
        "_get_tld_extractor",
        lambda: FakeExtractor(),
    )

    assert targets.get_registered_domain("sub.example.com") == "example.com"


def test_get_registered_domain_returns_none_when_result_has_no_domain(
    monkeypatch,
):
    import modules.domain.targets as targets

    class FakeExtractor:
        def __call__(self, hostname):
            class Result:
                top_domain_under_public_suffix = None

            return Result()

    monkeypatch.setattr(
        targets,
        "_get_tld_extractor",
        lambda: FakeExtractor(),
    )

    assert targets.get_registered_domain("example.com") is None


# --------------------------------------------------
# normalize_many ek senaryoları
# --------------------------------------------------

def test_normalize_many_removes_duplicates_and_preserves_order():
    valid, errors = normalize_many(
        [
            "example.com",
            "EXAMPLE.COM",
            "google.com",
            "example.com",
        ]
    )

    assert valid == ["example.com", "google.com"]
    assert errors == []


def test_normalize_many_supports_special_use_option():
    valid, errors = normalize_many(
        ["example.test", "example.com"],
        allow_special_use=True,
    )

    assert valid == ["example.test", "example.com"]
    assert errors == []


# --------------------------------------------------
# DNS kayıt adı ek senaryoları
# --------------------------------------------------

def test_dns_record_name_rejects_non_string_dkim_selector():
    with pytest.raises(InvalidDomainError, match="metin biçiminde"):
        dns_record_name("dkim", "example.com", selector=123)


def test_dns_record_name_rejects_selector_for_non_dkim_type():
    with pytest.raises(InvalidDomainError, match="yalnızca DKIM"):
        dns_record_name("dmarc", "example.com", selector="google")


def test_dns_record_name_rejects_overlong_record_name():
    hostname = ".".join(
        [
            "a" * 63,
            "b" * 63,
            "c" * 63,
            "com",
        ]
    )

    with pytest.raises(InvalidDomainError, match="kayıt adı çok uzun"):
        dns_record_name(
            "dkim",
            hostname,
            selector="s" * 63,
        )


def test_dns_record_name_accepts_case_insensitive_kind_and_selector():
    assert dns_record_name(
        "DKIM",
        "example.com",
        selector="Google",
    ) == "google._domainkey.example.com"


# --------------------------------------------------
# Opsiyonel bağımlılıkların yüklenememesi
# --------------------------------------------------

def test_idna_import_error_uses_builtin_fallback(monkeypatch):
    import builtins
    import importlib
    import modules.domain.targets as targets

    original_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "idna":
            raise ImportError("simulated missing idna")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    reloaded = importlib.reload(targets)

    assert reloaded.idna is None
    assert reloaded.normalize_domain("örnek.com") == "xn--rnek-4qa.com"

    importlib.reload(targets)


def test_tldextract_import_error_uses_none_fallback(monkeypatch):
    import builtins
    import importlib
    import modules.domain.targets as targets

    original_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "tldextract":
            raise ImportError("simulated missing tldextract")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    reloaded = importlib.reload(targets)

    assert reloaded.tldextract is None
    assert reloaded.get_registered_domain("example.com") is None

    importlib.reload(targets)
