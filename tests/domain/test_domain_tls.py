
import ssl

import pytest

from modules.domain.providers.tls import TLSProvider


@pytest.fixture
def valid_certificate(monkeypatch):
    certificate = {
        "issuer": (
            (("organizationName", "Example CA"),),
        ),
        "notBefore": "Jan  1 00:00:00 2025 GMT",
        "notAfter": "Jan  1 00:00:00 2027 GMT",
    }

    class FakeTLSConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def getpeercert(self):
            return certificate

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    class FakeContext:
        def wrap_socket(self, connection, server_hostname):
            return FakeTLSConnection()

    monkeypatch.setattr(
        "modules.domain.providers.tls.ssl.create_default_context",
        lambda: FakeContext(),
    )
    monkeypatch.setattr(
        "modules.domain.providers.tls.socket.create_connection",
        lambda *args, **kwargs: FakeConnection(),
    )

    return certificate


def test_collects_tls_certificate(valid_certificate):
    result = TLSProvider().collect("example.com")

    assert result.success is True
    assert result.source == "tls"
    assert result.data["issuer"] == "Example CA"
    assert result.data["valid_from"] == "2025-01-01T00:00:00Z"
    assert result.data["valid_to"] == "2027-01-01T00:00:00Z"


def test_missing_certificate_returns_failure(monkeypatch):
    class FakeTLSConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def getpeercert(self):
            return {}

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    class FakeContext:
        def wrap_socket(self, connection, server_hostname):
            return FakeTLSConnection()

    monkeypatch.setattr(
        "modules.domain.providers.tls.ssl.create_default_context",
        lambda: FakeContext(),
    )
    monkeypatch.setattr(
        "modules.domain.providers.tls.socket.create_connection",
        lambda *args, **kwargs: FakeConnection(),
    )

    result = TLSProvider().collect("example.com")

    assert result.success is False
    assert "sertifikası alınamadı" in result.error


def test_connection_error_returns_failure(monkeypatch):
    def raise_connection_error(*args, **kwargs):
        raise OSError("Connection refused")

    monkeypatch.setattr(
        "modules.domain.providers.tls.socket.create_connection",
        raise_connection_error,
    )

    result = TLSProvider().collect("example.com")

    assert result.success is False
    assert "OSError" in result.error


def test_extract_issuer():
    issuer = (
        (("countryName", "US"),),
        (("organizationName", "Example CA"),),
    )

    assert TLSProvider._extract_issuer(issuer) == "Example CA"


def test_missing_issuer_returns_none():
    issuer = ((("countryName", "US"),),)

    assert TLSProvider._extract_issuer(issuer) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (
            "Jan  1 00:00:00 2025 GMT",
            "2025-01-01T00:00:00Z",
        ),
        (None, None),
        ("invalid-date", None),
    ],
)
def test_format_date(value, expected):
    assert TLSProvider._format_date(value) == expected


def test_timeout_is_passed_to_connection(monkeypatch):
    received = {}

    class FakeTLSConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def getpeercert(self):
            return {
                "issuer": (),
                "notBefore": "Jan  1 00:00:00 2025 GMT",
                "notAfter": "Jan  1 00:00:00 2027 GMT",
            }

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    class FakeContext:
        def wrap_socket(self, connection, server_hostname):
            return FakeTLSConnection()

    def fake_connection(address, timeout):
        received["address"] = address
        received["timeout"] = timeout
        return FakeConnection()

    monkeypatch.setattr(
        "modules.domain.providers.tls.ssl.create_default_context",
        lambda: FakeContext(),
    )
    monkeypatch.setattr(
        "modules.domain.providers.tls.socket.create_connection",
        fake_connection,
    )

    result = TLSProvider(timeout=5).collect("example.com")

    assert result.success is True
    assert received["address"] == ("example.com", 443)
    assert received["timeout"] == 5


# --------------------------------------------------
# Issuer doğrulama dalları
# --------------------------------------------------

@pytest.mark.parametrize(
    "issuer",
    [
        None,
        "Example CA",
        [],
        (("invalid-group",),),
        ((("organizationName",),),),
        ((("countryName", "US"),),),
        ((("organizationName", 123),),),
    ],
)
def test_extract_issuer_rejects_invalid_structure(issuer):
    assert TLSProvider._extract_issuer(issuer) is None


def test_extract_issuer_rejects_non_tuple_group():
    issuer = ("invalid-group",)

    assert TLSProvider._extract_issuer(issuer) is None


def test_extract_issuer_rejects_invalid_attribute_length():
    issuer = ((("organizationName",),),)

    assert TLSProvider._extract_issuer(issuer) is None


# --------------------------------------------------
# TLS hata yakalama dalları
# --------------------------------------------------

@pytest.mark.parametrize(
    "error",
    [
        ssl.SSLError("TLS handshake failed"),
        ValueError("Invalid certificate"),
    ],
)
def test_tls_provider_catches_ssl_and_value_errors(monkeypatch, error):
    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeContext:
        def wrap_socket(self, connection, server_hostname):
            raise error

    monkeypatch.setattr(
        "modules.domain.providers.tls.ssl.create_default_context",
        lambda: FakeContext(),
    )
    monkeypatch.setattr(
        "modules.domain.providers.tls.socket.create_connection",
        lambda *args, **kwargs: FakeConnection(),
    )

    result = TLSProvider().collect("example.com")

    assert result.success is False
    assert type(error).__name__ in result.error
    assert str(error) in result.error


def test_tls_provider_handles_missing_certificate_fields(monkeypatch):
    class FakeTLSConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def getpeercert(self):
            return {
                "issuer": None,
                "notBefore": None,
                "notAfter": None,
            }

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeContext:
        def wrap_socket(self, connection, server_hostname):
            return FakeTLSConnection()

    monkeypatch.setattr(
        "modules.domain.providers.tls.ssl.create_default_context",
        lambda: FakeContext(),
    )
    monkeypatch.setattr(
        "modules.domain.providers.tls.socket.create_connection",
        lambda *args, **kwargs: FakeConnection(),
    )

    result = TLSProvider().collect("example.com")

    assert result.success is True
    assert result.data == {
        "issuer": None,
        "valid_from": None,
        "valid_to": None,
    }
    assert len(result.warnings) == 3
