
import requests
import pytest

from modules.domain.providers.certificate_transparency import (
    CertificateTransparencyProvider,
)


class FakeResponse:
    def __init__(self, data, status_code=200):
        self.data = data
        self.status_code = status_code

    def json(self):
        return self.data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(
                f"HTTP {self.status_code}"
            )


class FakeSession:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.headers = {}

    def get(self, url, params=None, timeout=None):
        if self.error:
            raise self.error

        return self.response


@pytest.fixture
def certificate_record():
    return {
        "id": 12345,
        "common_name": "example.com",
        "name_value": "example.com\nwww.example.com",
        "issuer_name": "Example CA",
        "not_before": "2025-01-01",
        "not_after": "2027-01-01",
    }


def test_collects_certificates(certificate_record):
    session = FakeSession(
        response=FakeResponse([certificate_record])
    )

    provider = CertificateTransparencyProvider(session=session)
    result = provider.collect("example.com")

    assert result.success is True
    assert result.source == "certificate_transparency"
    assert len(result.data["certificates"]) == 1
    assert result.data["certificates"][0]["id"] == "12345"
    assert result.data["certificates"][0]["issuer"] == "Example CA"


def test_invalid_records_are_skipped(certificate_record):
    session = FakeSession(
        response=FakeResponse([
            certificate_record,
            "invalid-record",
            {"common_name": "missing-id.com"},
        ])
    )

    result = CertificateTransparencyProvider(
        session=session
    ).collect("example.com")

    assert result.success is True
    assert len(result.data["certificates"]) == 1
    assert len(result.warnings) == 2


def test_duplicate_certificates_are_removed(certificate_record):
    session = FakeSession(
        response=FakeResponse([
            certificate_record,
            certificate_record,
        ])
    )

    result = CertificateTransparencyProvider(
        session=session
    ).collect("example.com")

    assert result.success is True
    assert len(result.data["certificates"]) == 1


def test_empty_response_returns_failure():
    session = FakeSession(response=FakeResponse([]))

    result = CertificateTransparencyProvider(
        session=session
    ).collect("example.com")

    assert result.success is False
    assert "bulunamadı" in result.error


def test_invalid_json_structure_returns_failure():
    session = FakeSession(response=FakeResponse({"error": "invalid"}))

    result = CertificateTransparencyProvider(
        session=session
    ).collect("example.com")

    assert result.success is False
    assert "liste değil" in result.error


def test_http_error_returns_failure():
    session = FakeSession(
        response=FakeResponse(None, status_code=500)
    )

    result = CertificateTransparencyProvider(
        session=session
    ).collect("example.com")

    assert result.success is False
    assert "HTTPError" in result.error


def test_connection_error_returns_failure():
    session = FakeSession(
        error=requests.ConnectionError("Connection failed")
    )

    result = CertificateTransparencyProvider(
        session=session
    ).collect("example.com")

    assert result.success is False
    assert "ConnectionError" in result.error


def test_missing_optional_fields_are_allowed():
    record = {"id": 123}

    result = CertificateTransparencyProvider._parse_certificate(
        record
    )

    assert result is not None
    assert result["id"] == "123"
    assert result["common_name"] is None
    assert result["issuer"] is None


def test_invalid_certificate_id_is_rejected():
    record = {"id": True}

    result = CertificateTransparencyProvider._parse_certificate(
        record
    )

    assert result is None


def test_user_agent_is_configured():
    session = FakeSession(response=FakeResponse([]))

    CertificateTransparencyProvider(session=session)

    assert (
        session.headers["User-Agent"]
        == "Internet-Trust-Intelligence-Platform/1.0"
    )


def test_timeout_is_passed_to_request(certificate_record):
    session = FakeSession(
        response=FakeResponse([certificate_record])
    )

    provider = CertificateTransparencyProvider(
        timeout=5,
        session=session,
    )

    received = {}
    original_get = session.get

    def tracked_get(url, params=None, timeout=None):
        received["timeout"] = timeout
        return original_get(url, params, timeout)

    session.get = tracked_get

    result = provider.collect("example.com")

    assert result.success is True
    assert received["timeout"] == 5


# --------------------------------------------------
# Sertifika alan türü doğrulamaları
# --------------------------------------------------

@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("common_name", 123),
        ("name_value", ["example.com"]),
        ("issuer_name", False),
    ],
)
def test_parse_certificate_rejects_non_string_optional_fields(
    field,
    value,
):
    record = {
        "id": 12345,
        field: value,
    }

    result = CertificateTransparencyProvider._parse_certificate(record)

    assert result is None


def test_parse_certificate_accepts_valid_optional_fields():
    record = {
        "id": 12345,
        "common_name": "example.com",
        "name_value": "example.com",
        "issuer_name": "Example CA",
    }

    result = CertificateTransparencyProvider._parse_certificate(record)

    assert result == {
        "id": "12345",
        "common_name": "example.com",
        "name_value": "example.com",
        "issuer": "Example CA",
        "not_before": None,
        "not_after": None,
    }


def test_json_value_error_returns_failure():
    class InvalidJSONResponse:
        def raise_for_status(self):
            pass

        def json(self):
            raise ValueError("Invalid JSON payload")

    session = FakeSession(response=InvalidJSONResponse())

    result = CertificateTransparencyProvider(
        session=session
    ).collect("example.com")

    assert result.success is False
    assert "CT yanıtı okunamadı" in result.error
    assert "Invalid JSON payload" in result.error
