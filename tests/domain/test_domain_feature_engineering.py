
from datetime import datetime, timezone

import pytest

from modules.domain.feature_engineering import (
    FEATURE_COLUMNS,
    engineer_domain_features,
)
from modules.domain.targets import DomainTarget


REFERENCE_TIME = datetime(2024, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def target():
    return DomainTarget(
        original="example.com",
        hostname="example.com",
        unicode_hostname="example.com",
        tld="com",
        registered_domain="example.com",
        is_idn=False,
    )


@pytest.fixture
def cleaned_data():
    return {
        "rdap": {
            "registration_date": "2020-01-01T00:00:00Z",
            "expiration_date": "2025-01-01T00:00:00Z",
            "registrar": "Example Registrar",
            "domain_age_days": 1460,
        },
        "dns": {
            "A": ["192.0.2.1"],
            "AAAA": ["2001:db8::1"],
            "NS": ["ns1.example.com"],
            "MX": ["mail.example.com"],
            "TXT": ["v=spf1 include:example.com ~all"],
        },
        "tls": {
            "issuer": "Example CA",
            "valid_from": "2023-01-01T00:00:00Z",
            "valid_to": "2025-01-01T00:00:00Z",
        },
    }


@pytest.fixture
def collection_result():
    return {
        "envelope": {
            "sources": [
                "rdap",
                "dns",
                "tls",
                "certificate_transparency",
            ]
        },
        "warnings": {},
        "certificate_transparency": {
            "certificates": [
                {
                    "id": 1,
                    "common_name": "example.com",
                    "name_value": "example.com\nwww.example.com",
                    "issuer": "Example CA",
                    "not_before": "2023-12-15T00:00:00",
                    "not_after": "2024-12-15T00:00:00",
                },
                {
                    "id": 2,
                    "common_name": "*.example.com",
                    "name_value": "*.example.com",
                    "issuer": "Example CA",
                    "not_before": "2023-10-15T00:00:00",
                    "not_after": "2024-10-15T00:00:00",
                },
            ]
        },
    }


def run_engineering(
    target,
    cleaned_data,
    collection_result,
    reference_time=REFERENCE_TIME,
):
    return engineer_domain_features(
        cleaned_data=cleaned_data,
        target=target,
        collection_result=collection_result,
        reference_time=reference_time,
    )


def test_output_structure(target, cleaned_data, collection_result):
    result = run_engineering(
        target, cleaned_data, collection_result
    )

    assert result["feature_version"] == "3"
    assert set(result["features"]) == set(FEATURE_COLUMNS)
    assert isinstance(result["evidence"], dict)
    assert isinstance(result["data_quality_issues"], list)


def test_domain_age_and_expiration(
    target, cleaned_data, collection_result
):
    features = run_engineering(
        target, cleaned_data, collection_result
    )["features"]

    assert features["domain_age_days"] == 1461
    assert features["days_until_expiration"] == 366
    assert features["is_expired"] is False


def test_ssl_features(target, cleaned_data, collection_result):
    features = run_engineering(
        target, cleaned_data, collection_result
    )["features"]

    assert features["ssl_days_remaining"] == 366
    assert features["ssl_is_expired"] is False
    assert features["ssl_not_yet_valid"] is False
    assert features["ssl_validity_days"] == 731
    assert features["ssl_days_since_activation"] == 365


def test_invalid_ssl_interval(
    target, cleaned_data, collection_result
):
    cleaned_data["tls"]["valid_from"] = "2025-01-01T00:00:00Z"
    cleaned_data["tls"]["valid_to"] = "2024-01-01T00:00:00Z"

    result = run_engineering(
        target, cleaned_data, collection_result
    )
    features = result["features"]

    assert features["ssl_days_remaining"] is None
    assert features["ssl_is_expired"] is None
    assert features["ssl_not_yet_valid"] is None
    assert features["ssl_validity_days"] is None
    assert features["ssl_days_since_activation"] is None
    assert result["data_quality_issues"]


def test_dns_features(target, cleaned_data, collection_result):
    features = run_engineering(
        target, cleaned_data, collection_result
    )["features"]

    assert features["dns_record_count"] == 5
    assert features["dns_a_record_count"] == 1
    assert features["dns_aaaa_record_count"] == 1
    assert features["dns_ns_record_count"] == 1
    assert features["dns_mx_record_count"] == 1
    assert features["dns_txt_record_count"] == 1
    assert features["has_mx_record"] is True
    assert features["has_ns_record"] is True
    assert features["has_spf"] is True


def test_empty_dns_records_are_not_claimed_absent(
    target, cleaned_data, collection_result
):
    cleaned_data["dns"] = {
        "A": [],
        "AAAA": [],
        "NS": [],
        "MX": [],
        "TXT": [],
    }

    features = run_engineering(
        target, cleaned_data, collection_result
    )["features"]

    assert features["dns_record_count"] == 0
    assert features["has_mx_record"] is None
    assert features["has_ns_record"] is None
    assert features["has_spf"] is None


def test_invalid_dns_record_data(
    target, cleaned_data, collection_result
):
    cleaned_data["dns"]["A"] = [123]

    result = run_engineering(
        target, cleaned_data, collection_result
    )

    assert result["features"]["dns_a_record_count"] is None
    assert result["data_quality_issues"]


def test_lexical_features(target, cleaned_data, collection_result):
    features = run_engineering(
        target, cleaned_data, collection_result
    )["features"]

    assert features["domain_length"] == 11
    assert features["domain_label_count"] == 2
    assert features["subdomain_depth"] == 0
    assert features["registered_domain_length"] == 11
    assert features["is_idn"] is False


def test_ct_features(target, cleaned_data, collection_result):
    features = run_engineering(
        target, cleaned_data, collection_result
    )["features"]

    assert features["ct_available"] is True
    assert features["ct_certificate_count"] == 2
    assert features["ct_unique_issuer_count"] == 1
    assert features["ct_recent_30_days_count"] == 1
    assert features["ct_recent_90_days_count"] == 2
    assert features["ct_wildcard_name_count"] == 1


def test_duplicate_ct_certificates(
    target, cleaned_data, collection_result
):
    certificates = collection_result["certificate_transparency"][
        "certificates"
    ]
    certificates.append(certificates[0].copy())

    features = run_engineering(
        target, cleaned_data, collection_result
    )["features"]

    assert features["ct_certificate_count"] == 2


def test_ct_certificate_without_id(
    target, cleaned_data, collection_result
):
    certificates = collection_result["certificate_transparency"][
        "certificates"
    ]

    certificates[0].pop("id")
    certificates.append(certificates[0].copy())

    features = run_engineering(
        target, cleaned_data, collection_result
    )["features"]

    assert features["ct_certificate_count"] == 2


def test_future_ct_date_is_reported(
    target, cleaned_data, collection_result
):
    certificates = collection_result["certificate_transparency"][
        "certificates"
    ]
    certificates[0]["not_before"] = "2025-01-01T00:00:00"

    result = run_engineering(
        target, cleaned_data, collection_result
    )

    assert result["features"]["ct_recent_30_days_count"] is None
    assert result["data_quality_issues"]


def test_unavailable_sources_return_none(
    target, cleaned_data, collection_result
):
    collection_result["envelope"]["sources"] = []

    features = run_engineering(
        target, cleaned_data, collection_result
    )["features"]

    assert features["rdap_available"] is False
    assert features["dns_available"] is False
    assert features["tls_available"] is False
    assert features["ct_available"] is False

    assert features["domain_age_days"] is None
    assert features["dns_record_count"] is None
    assert features["ssl_days_remaining"] is None
    assert features["ct_certificate_count"] is None


def test_future_registration_date(
    target, cleaned_data, collection_result
):
    cleaned_data["rdap"]["registration_date"] = (
        "2025-01-01T00:00:00Z"
    )

    result = run_engineering(
        target, cleaned_data, collection_result
    )

    assert result["features"]["domain_age_days"] is None
    assert result["data_quality_issues"]


def test_naive_reference_time_is_rejected(
    target, cleaned_data, collection_result
):
    naive_time = datetime(2024, 1, 1)

    with pytest.raises(ValueError):
        run_engineering(
            target,
            cleaned_data,
            collection_result,
            reference_time=naive_time,
        )


def test_invalid_target_is_rejected(
    cleaned_data, collection_result
):
    with pytest.raises(TypeError):
        run_engineering(
            None,
            cleaned_data,
            collection_result,
        )
