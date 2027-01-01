from datetime import datetime, timezone, timedelta

import pytest

from modules.domain.evidence.helpers import (
    EvidenceBuildError,
    get_mapping,
    get_finding_value,
    normalize_finding,
    parse_datetime,
    get_collection_metadata,
)
from modules.domain.evidence.descriptions import create_description
from modules.domain.evidence.sources import (
    RDAP,
    DNS,
    TLS,
    CERTIFICATE_TRANSPARENCY,
)


# ---------------------------------------------------------
# get_mapping
# ---------------------------------------------------------

def test_get_mapping_returns_mapping():
    value = {"target": "example.com"}
    assert get_mapping(value, "payload") is value


@pytest.mark.parametrize("value", [None, [], "text", 123])
def test_get_mapping_rejects_non_mapping(value):
    with pytest.raises(EvidenceBuildError, match="payload"):
        get_mapping(value, "payload")


# ---------------------------------------------------------
# get_finding_value
# ---------------------------------------------------------

def test_get_finding_value_from_dict():
    assert get_finding_value({"code": "TEST"}, "code") == "TEST"


def test_get_finding_value_dict_default():
    assert get_finding_value({}, "missing", "fallback") == "fallback"


def test_get_finding_value_from_object():
    class Finding:
        code = "DOMAIN_TEST"

    assert get_finding_value(Finding(), "code") == "DOMAIN_TEST"


def test_get_finding_value_object_default():
    class Finding:
        pass

    assert get_finding_value(Finding(), "missing", "fallback") == "fallback"


# ---------------------------------------------------------
# normalize_finding
# ---------------------------------------------------------

def test_normalize_finding_from_mapping():
    result = normalize_finding({
        "code": "DOMAIN_TEST",
        "severity": "high",
        "title": "Test title",
        "description": "Test description",
        "evidence": {"source": "rdap"},
    })

    assert result == {
        "code": "DOMAIN_TEST",
        "severity": "high",
        "title": "Test title",
        "description": "Test description",
        "evidence": {"source": "rdap"},
    }


def test_normalize_finding_defaults_optional_fields():
    result = normalize_finding({
        "code": "DOMAIN_TEST",
        "severity": "low",
    })

    assert result["title"] is None
    assert result["description"] is None
    assert result["evidence"] == {}


def test_normalize_finding_converts_to_dict():
    class Finding:
        def to_dict(self):
            return {
                "code": "DOMAIN_TEST",
                "severity": "medium",
                "evidence": {"key": "value"},
            }

    result = normalize_finding(Finding())
    assert result["code"] == "DOMAIN_TEST"
    assert result["evidence"] == {"key": "value"}


def test_normalize_finding_rejects_object_without_to_dict():
    with pytest.raises(EvidenceBuildError, match="Finding"):
        normalize_finding(object())


def test_normalize_finding_rejects_non_callable_to_dict():
    class Finding:
        to_dict = "not callable"

    with pytest.raises(EvidenceBuildError, match="Finding"):
        normalize_finding(Finding())


@pytest.mark.parametrize("code", [None, "", "   ", 123])
def test_normalize_finding_rejects_invalid_code(code):
    with pytest.raises(EvidenceBuildError, match="code"):
        normalize_finding({
            "code": code,
            "severity": "high",
        })


@pytest.mark.parametrize("severity", [None, 1, [], {}])
def test_normalize_finding_rejects_invalid_severity(severity):
    with pytest.raises(EvidenceBuildError, match="severity"):
        normalize_finding({
            "code": "DOMAIN_TEST",
            "severity": severity,
        })


@pytest.mark.parametrize("evidence", [None, [], "invalid", 123])
def test_normalize_finding_rejects_invalid_evidence(evidence):
    with pytest.raises(EvidenceBuildError, match="evidence"):
        normalize_finding({
            "code": "DOMAIN_TEST",
            "severity": "high",
            "evidence": evidence,
        })


# ---------------------------------------------------------
# parse_datetime
# ---------------------------------------------------------

def test_parse_datetime_converts_z_to_utc():
    result = parse_datetime("2025-01-02T03:04:05Z", "created_at")

    assert result.tzinfo == timezone.utc
    assert result.isoformat() == "2025-01-02T03:04:05+00:00"


def test_parse_datetime_converts_offset_to_utc():
    result = parse_datetime(
        "2025-01-02T06:04:05+03:00",
        "created_at",
    )

    assert result == datetime(
        2025, 1, 2, 3, 4, 5, tzinfo=timezone.utc
    )


def test_parse_datetime_accepts_aware_datetime():
    value = datetime(
        2025, 1, 2, 3, 4, 5,
        tzinfo=timezone(timedelta(hours=3)),
    )

    result = parse_datetime(value, "created_at")

    assert result.hour == 0
    assert result.tzinfo == timezone.utc


def test_parse_datetime_rejects_invalid_iso_string():
    with pytest.raises(EvidenceBuildError, match="ISO tarih"):
        parse_datetime("not-a-date", "created_at")


@pytest.mark.parametrize("value", [None, 123, [], {}])
def test_parse_datetime_rejects_non_datetime_values(value):
    with pytest.raises(EvidenceBuildError, match="datetime"):
        parse_datetime(value, "created_at")


def test_parse_datetime_rejects_naive_datetime():
    value = datetime(2025, 1, 2, 3, 4, 5)

    with pytest.raises(EvidenceBuildError, match="saat dilimi"):
        parse_datetime(value, "created_at")


# ---------------------------------------------------------
# get_collection_metadata
# ---------------------------------------------------------

def valid_envelope():
    return {
        "module": "domain",
        "target": "example.com",
        "sources": ["rdap", "dns", "tls"],
        "collection_status": "success",
        "collected_at": "2025-01-02T03:04:05Z",
        "collection_id": "collection-1",
        "assessment_id": "assessment-1",
    }


def test_get_collection_metadata_from_envelope():
    envelope = valid_envelope()
    analyzed_at = "2025-01-02T04:04:05Z"

    result = get_collection_metadata(
        {"envelope": envelope},
        analyzed_at,
    )

    assert result["envelope"] is envelope
    assert result["target"] == "example.com"
    assert result["sources"] == frozenset({"rdap", "dns", "tls"})
    assert result["collection_status"] == "success"
    assert result["collection_id"] == "collection-1"
    assert result["assessment_id"] == "assessment-1"
    assert result["analyzed_at"] == datetime(
        2025, 1, 2, 4, 4, 5, tzinfo=timezone.utc
    )


def test_get_collection_metadata_accepts_direct_envelope():
    result = get_collection_metadata(valid_envelope(), None)

    assert result["target"] == "example.com"
    assert result["sources"] == frozenset({"rdap", "dns", "tls"})
    assert result["analyzed_at"].tzinfo == timezone.utc


def test_get_collection_metadata_accepts_missing_module():
    envelope = valid_envelope()
    envelope.pop("module")

    result = get_collection_metadata(envelope, None)

    assert result["target"] == "example.com"


@pytest.mark.parametrize("status", ["success", "partial", "failed"])
def test_get_collection_metadata_accepts_valid_status(status):
    envelope = valid_envelope()
    envelope["collection_status"] = status

    result = get_collection_metadata(envelope, None)

    assert result["collection_status"] == status


@pytest.mark.parametrize(
    "envelope",
    [
        None,
        "invalid",
        [],
    ],
)
def test_get_collection_metadata_rejects_invalid_envelope(envelope):
    with pytest.raises(EvidenceBuildError, match="envelope"):
        get_collection_metadata({"envelope": envelope}, None)


def test_get_collection_metadata_rejects_wrong_module():
    envelope = valid_envelope()
    envelope["module"] = "other"

    with pytest.raises(EvidenceBuildError, match="domain"):
        get_collection_metadata(envelope, None)


@pytest.mark.parametrize("target", [None, "", "   ", 123])
def test_get_collection_metadata_rejects_invalid_target(target):
    envelope = valid_envelope()
    envelope["target"] = target

    with pytest.raises(EvidenceBuildError, match="target"):
        get_collection_metadata(envelope, None)


@pytest.mark.parametrize("sources", ["rdap", None, 123, {}])
def test_get_collection_metadata_rejects_invalid_sources_type(sources):
    envelope = valid_envelope()
    envelope["sources"] = sources

    with pytest.raises(EvidenceBuildError, match="sources"):
        get_collection_metadata(envelope, None)


def test_get_collection_metadata_rejects_non_string_source():
    envelope = valid_envelope()
    envelope["sources"] = ["rdap", 123]

    with pytest.raises(EvidenceBuildError, match="metinlerden"):
        get_collection_metadata(envelope, None)


def test_get_collection_metadata_rejects_invalid_status():
    envelope = valid_envelope()
    envelope["collection_status"] = "unknown"

    with pytest.raises(EvidenceBuildError, match="collection_status"):
        get_collection_metadata(envelope, None)


def test_get_collection_metadata_rejects_missing_collected_at():
    envelope = valid_envelope()
    envelope["collected_at"] = None

    with pytest.raises(EvidenceBuildError, match="collected_at"):
        get_collection_metadata(envelope, None)


def test_get_collection_metadata_rejects_invalid_collected_at():
    envelope = valid_envelope()
    envelope["collected_at"] = "invalid-date"

    with pytest.raises(EvidenceBuildError, match="ISO tarih"):
        get_collection_metadata(envelope, None)


def test_get_collection_metadata_rejects_invalid_analyzed_at():
    with pytest.raises(EvidenceBuildError, match="analyzed_at"):
        get_collection_metadata(valid_envelope(), "invalid-date")


# ---------------------------------------------------------
# create_description - RDAP
# ---------------------------------------------------------

def finding(title="Domain finding"):
    return {
        "code": "DOMAIN_TEST",
        "title": title,
    }


def test_create_description_rdap_includes_available_fields():
    result = create_description(
        finding(),
        RDAP,
        "example.com",
        {
            "registration_date": "2020-01-01",
            "expiration_date": "2030-01-01",
            "registrar": "Example Registrar",
            "domain_age_days": 1000,
        },
    )

    assert "RDAP" in result
    assert "registration_date: 2020-01-01" in result
    assert "registrar: Example Registrar" in result


def test_create_description_rdap_empty_fields():
    result = create_description(finding(), RDAP, "example.com", {})

    assert "İlgili kayıt alanlarında değer bulunamadı." in result


# ---------------------------------------------------------
# create_description - DNS
# ---------------------------------------------------------

def test_create_description_dns_includes_record_counts():
    result = create_description(
        finding(),
        DNS,
        "example.com",
        {
            "A": ["1.1.1.1", "2.2.2.2"],
            "MX": ["mail.example.com"],
            "TXT": ["v=spf1"],
        },
    )

    assert "A: 2 kayıt" in result
    assert "MX: 1 kayıt" in result
    assert "TXT: 1 kayıt" in result


def test_create_description_dns_empty_records():
    result = create_description(finding(), DNS, "example.com", {})

    assert "İlgili DNS kayıtları bulunamadı." in result


# ---------------------------------------------------------
# create_description - TLS
# ---------------------------------------------------------

def test_create_description_tls_includes_available_fields():
    result = create_description(
        finding(),
        TLS,
        "example.com",
        {
            "issuer": "Example CA",
            "valid_from": "2025-01-01",
            "valid_to": "2026-01-01",
        },
    )

    assert "issuer: Example CA" in result
    assert "valid_from: 2025-01-01" in result
    assert "valid_to: 2026-01-01" in result


def test_create_description_tls_empty_fields():
    result = create_description(finding(), TLS, "example.com", {})

    assert "TLS sertifika alanlarında değer bulunamadı." in result


# ---------------------------------------------------------
# create_description - Certificate Transparency
# ---------------------------------------------------------

def test_create_description_ct_includes_certificate_count():
    result = create_description(
        finding(),
        CERTIFICATE_TRANSPARENCY,
        "example.com",
        {"certificates": [{"id": "1"}, {"id": "2"}]},
    )

    assert "2 sertifika kaydı kanıt kapsamına alındı." in result


def test_create_description_ct_includes_omitted_count():
    result = create_description(
        finding(),
        CERTIFICATE_TRANSPARENCY,
        "example.com",
        {
            "certificates": [{"id": "1"}],
            "omitted_certificate_count": 5,
        },
    )

    assert "1 sertifika kaydı" in result
    assert "5 kayıt boyut sınırı nedeniyle" in result


def test_create_description_ct_defaults_missing_certificates():
    result = create_description(
        finding(),
        CERTIFICATE_TRANSPARENCY,
        "example.com",
        {},
    )

    assert "0 sertifika kaydı" in result


# ---------------------------------------------------------
# create_description - common behavior
# ---------------------------------------------------------

def test_create_description_uses_finding_code_without_title():
    result = create_description(
        finding(None),
        RDAP,
        "example.com",
        {},
    )

    assert result.startswith("DOMAIN_TEST:")


def test_create_description_strips_title():
    result = create_description(
        finding("  Custom title  "),
        RDAP,
        "example.com",
        {},
    )

    assert result.startswith("Custom title:")


def test_create_description_rejects_unknown_source():
    with pytest.raises(KeyError):
        create_description(finding(), "unknown", "example.com", {})


def test_create_description_respects_maximum_length():
    result = create_description(
        finding("A" * 2500),
        RDAP,
        "example.com",
        {},
    )

    assert len(result) == 2000
