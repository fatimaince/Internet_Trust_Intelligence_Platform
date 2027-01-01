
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


# ---------------------------------------------------------
# Yardımcı fonksiyonların sınır durumları
# ---------------------------------------------------------

from modules.domain import feature_engineering as fe


@pytest.mark.parametrize(
    ("value", "assume_utc", "expected", "has_issue"),
    [
        (None, False, None, False),
        (123, False, None, True),
        ("not-a-date", False, None, True),
        ("2024-01-01T00:00:00", False, None, True),
        (
            "2024-01-01T00:00:00",
            True,
            datetime(2024, 1, 1, tzinfo=timezone.utc),
            False,
        ),
        (
            "2024-01-01T03:00:00+03:00",
            False,
            datetime(2024, 1, 1, tzinfo=timezone.utc),
            False,
        ),
    ],
)
def test_parse_date_edge_cases(
    value, assume_utc, expected, has_issue
):
    issues = []

    result = fe._parse_date(
        value,
        issues,
        "test_date",
        assume_utc=assume_utc,
    )

    assert result == expected
    assert bool(issues) is has_issue


@pytest.mark.parametrize(
    "collection_result",
    [
        {},
        {"envelope": None},
        {"envelope": []},
        {"envelope": {"sources": None}},
        {"envelope": {"sources": "rdap"}},
        {"envelope": {"sources": []}},
    ],
)
def test_source_available_invalid_envelopes(collection_result):
    assert fe._source_available(
        collection_result, "rdap"
    ) is False


def test_source_available_success():
    assert fe._source_available(
        {"envelope": {"sources": ["rdap", "dns"]}},
        "rdap",
    ) is True


def test_calculate_entropy_empty_string():
    assert fe._calculate_entropy("") is None


def test_calculate_entropy_single_character():
    assert fe._calculate_entropy("aaaa") == 0.0


def test_calculate_entropy_multiple_characters():
    assert fe._calculate_entropy("abab") == pytest.approx(1.0)


@pytest.mark.parametrize(
    ("age", "expected"),
    [
        (None, None),
        (0, "new"),
        (364, "new"),
        (365, "medium"),
        (1094, "medium"),
        (1095, "old"),
    ],
)
def test_domain_age_category_boundaries(age, expected):
    assert fe._get_domain_age_category(age) == expected


def test_dns_unavailable_returns_none_features():
    issues = []

    result = fe._get_dns_features(
        {"A": ["192.0.2.1"]},
        False,
        issues,
    )

    assert all(value is None for value in result.values())
    assert issues == []


@pytest.mark.parametrize(
    "dns_data",
    [
        {},
        {"A": "192.0.2.1"},
        {"A": [123]},

    ],
)
def test_dns_invalid_or_incomplete_records(dns_data):
    issues = []

    result = fe._get_dns_features(
        dns_data,
        True,
        issues,
    )

    assert result["dns_record_count"] is None
    assert result["dns_a_record_count"] is None
    assert result["has_mx_record"] is None
    assert issues


def test_dns_spf_detection_is_case_insensitive():
    issues = []

    result = fe._get_dns_features(
        {
            "A": [],
            "AAAA": [],
            "NS": [],
            "MX": [],
            "TXT": ["V=SPF1 include:example.com"],
        },
        True,
        issues,
    )

    assert result["has_spf"] is True
    assert result["dns_txt_record_count"] == 1
    assert issues == []


def test_lexical_features_without_registered_domain():
    target_without_registered_domain = DomainTarget(
        original="localhost",
        hostname="localhost",
        unicode_hostname="localhost",
        tld="",
        registered_domain="",
        is_idn=False,
    )

    result = fe._get_lexical_features(
        target_without_registered_domain
    )

    assert result["subdomain_depth"] is None
    assert result["registered_domain_length"] is None
    assert result["registered_domain_entropy"] is None
    assert result["domain_length"] == len("localhost")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("  Example   CA  ", "example ca"),
        ("EXAMPLE.COM", "example.com"),
        (123, "123"),
        (None, ""),
        (" \n ", ""),
    ],
)
def test_normalize_fingerprint_value(value, expected):
    assert fe._normalize_fingerprint_value(value) == expected


def test_certificate_key_uses_id():
    result = fe._certificate_key(
        {
            "id": 123,
            "common_name": "example.com",
        }
    )

    assert result == ("id", "123")


def test_certificate_key_uses_normalized_content():
    first = {
        "common_name": " Example.COM ",
        "issuer": " Example CA ",
    }
    second = {
        "common_name": "example.com",
        "issuer": "example ca",
    }

    assert fe._certificate_key(first) == fe._certificate_key(second)


def test_certificate_key_without_identity_returns_none():
    assert fe._certificate_key({}) is None


def test_ct_source_unavailable_returns_none_features():
    issues = []

    features, certificates = fe._get_ct_features(
        {},
        REFERENCE_TIME,
        issues,
    )

    assert all(value is None for value in features.values())
    assert certificates == []
    assert issues == []


@pytest.mark.parametrize(
    ("ct_data", "expected_issue"),
    [
        (None, "CT: Sertifika verisi geçersiz."),
        ("invalid", "CT: Sertifika verisi geçersiz."),
        (
            {},
            "CT: Sertifika listesi bulunamadı.",
        ),
        (
            {"certificates": None},
            "CT: Sertifika listesi bulunamadı.",
        ),
    ],
)
def test_ct_invalid_data_returns_unavailable_features(
    ct_data, expected_issue
):
    issues = []

    result, certificates = fe._get_ct_features(
        {
            "envelope": {
                "sources": ["certificate_transparency"]
            },
            "certificate_transparency": ct_data,
        },
        REFERENCE_TIME,
        issues,
    )

    assert all(value is None for value in result.values())
    assert certificates == []
    assert expected_issue in issues


def test_ct_skips_non_dictionary_certificates():
    issues = []

    result, certificates = fe._get_ct_features(
        {
            "envelope": {
                "sources": ["certificate_transparency"]
            },
            "certificate_transparency": {
                "certificates": [
                    "invalid",
                    123,
                    None,
                ]
            },
        },
        REFERENCE_TIME,
        issues,
    )

    assert result["ct_certificate_count"] == 0
    assert certificates == []
    assert len(issues) == 3


def test_ct_skips_certificates_without_identity():
    issues = []

    result, certificates = fe._get_ct_features(
        {
            "envelope": {
                "sources": ["certificate_transparency"]
            },
            "certificate_transparency": {
                "certificates": [
                    {},
                    {"issuer": None},
                ]
            },
        },
        REFERENCE_TIME,
        issues,
    )

    assert result["ct_certificate_count"] == 0
    assert certificates == []
    assert len(issues) == 2


def test_ct_handles_missing_and_invalid_certificate_dates():
    issues = []

    result, certificates = fe._get_ct_features(
        {
            "envelope": {
                "sources": ["certificate_transparency"]
            },
            "certificate_transparency": {
                "certificates": [
                    {
                        "id": 1,
                        "issuer": "Example CA",
                        "common_name": "example.com",
                        "not_before": None,
                    },
                    {
                        "id": 2,
                        "issuer": "Example CA",
                        "common_name": "www.example.com",
                        "not_before": "invalid-date",
                    },
                ]
            },
        },
        REFERENCE_TIME,
        issues,
    )

    assert result["ct_certificate_count"] == 2
    assert result["ct_unique_issuer_count"] == 1
    assert result["ct_latest_certificate_age_days"] is None
    assert result["ct_oldest_certificate_age_days"] is None
    assert result["ct_recent_30_days_count"] is None
    assert result["ct_recent_90_days_count"] is None
    assert result["ct_unique_name_count"] == 2
    assert len(certificates) == 2
    assert issues


def test_ct_handles_future_certificate_date():
    issues = []

    result, _ = fe._get_ct_features(
        {
            "envelope": {
                "sources": ["certificate_transparency"]
            },
            "certificate_transparency": {
                "certificates": [
                    {
                        "id": 1,
                        "common_name": "*.example.com",
                        "issuer": "Example CA",
                        "not_before": "2025-01-01T00:00:00",
                    }
                ]
            },
        },
        REFERENCE_TIME,
        issues,
    )

    assert result["ct_certificate_count"] == 1
    assert result["ct_latest_certificate_age_days"] is None
    assert result["ct_recent_30_days_count"] is None
    assert result["ct_recent_90_days_count"] is None
    assert result["ct_wildcard_name_count"] == 1
    assert any("ileride" in issue for issue in issues)


def test_ct_extracts_names_and_deduplicates_issuers():
    issues = []

    result, certificates = fe._get_ct_features(
        {
            "envelope": {
                "sources": ["certificate_transparency"]
            },
            "certificate_transparency": {
                "certificates": [
                    {
                        "id": 1,
                        "issuer": " Example CA ",
                        "common_name": "EXAMPLE.COM",
                        "name_value": (
                            "example.com\n"
                            "*.example.com\n"
                            "www.example.com"
                        ),
                        "not_before": "2023-12-15T00:00:00",
                    },
                    {
                        "id": 2,
                        "issuer": "example ca",
                        "common_name": "",
                        "name_value": "",
                        "not_before": "2023-10-15T00:00:00",
                    },
                ]
            },
        },
        REFERENCE_TIME,
        issues,
    )

    assert result["ct_unique_issuer_count"] == 1
    assert result["ct_unique_name_count"] == 3
    assert result["ct_wildcard_name_count"] == 1
    assert result["ct_recent_30_days_count"] == 1
    assert result["ct_recent_90_days_count"] == 2
    assert len(certificates) == 2
    assert issues == []


# ---------------------------------------------------------
# Ana fonksiyon doğrulama ve eksik veri senaryoları
# ---------------------------------------------------------

def test_invalid_cleaned_data_type(
    target, collection_result
):
    with pytest.raises(TypeError):
        run_engineering(
            None,
            [],
            collection_result,
        )


def test_invalid_collection_result_type(
    target, cleaned_data
):
    with pytest.raises(TypeError):
        run_engineering(
            target,
            cleaned_data,
            [],
        )


@pytest.mark.parametrize(
    "invalid_section",
    ["rdap", "dns", "tls"],
)
def test_invalid_cleaned_data_sections(
    target, cleaned_data, collection_result, invalid_section
):
    cleaned_data[invalid_section] = []

    with pytest.raises(ValueError):
        run_engineering(
            target,
            cleaned_data,
            collection_result,
        )


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("rdap", "registration_date", 123),
        ("rdap", "expiration_date", "invalid-date"),
        ("tls", "valid_from", 123),
        ("tls", "valid_to", "invalid-date"),
    ],
)
def test_invalid_rdap_and_tls_dates(
    target,
    cleaned_data,
    collection_result,
    section,
    field,
    value,
):
    cleaned_data[section][field] = value

    result = run_engineering(
        target,
        cleaned_data,
        collection_result,
    )

    assert result["data_quality_issues"]


def test_tls_not_yet_valid_certificate(
    target, cleaned_data, collection_result
):
    cleaned_data["tls"]["valid_from"] = "2025-01-01T00:00:00Z"
    cleaned_data["tls"]["valid_to"] = "2026-01-01T00:00:00Z"

    features = run_engineering(
        target,
        cleaned_data,
        collection_result,
    )["features"]

    assert features["ssl_not_yet_valid"] is True
    assert features["ssl_days_since_activation"] is None


def test_tls_missing_dates(
    target, cleaned_data, collection_result
):
    cleaned_data["tls"]["valid_from"] = None
    cleaned_data["tls"]["valid_to"] = None

    features = run_engineering(
        target,
        cleaned_data,
        collection_result,
    )["features"]

    assert features["ssl_days_remaining"] is None
    assert features["ssl_is_expired"] is None
    assert features["ssl_not_yet_valid"] is None
    assert features["ssl_validity_days"] is None
    assert features["ssl_days_since_activation"] is None


def test_expired_domain(
    target, cleaned_data, collection_result
):
    cleaned_data["rdap"]["expiration_date"] = (
        "2023-12-31T00:00:00Z"
    )

    result = run_engineering(
        target,
        cleaned_data,
        collection_result,
    )

    assert result["features"]["is_expired"] is True
    assert result["features"]["days_until_expiration"] == -1


def test_missing_optional_sections_are_allowed(
    target, collection_result
):
    result = run_engineering(
        target,
        {},
        collection_result,
    )

    assert result["features"]["domain_age_days"] is None
    assert result["features"]["ssl_days_remaining"] is None
    assert result["features"]["dns_record_count"] is None


def test_duplicate_data_quality_issues_are_removed(
    target, cleaned_data, collection_result
):
    cleaned_data["dns"]["A"] = [123]

    result = run_engineering(
        target,
        cleaned_data,
        collection_result,
    )

    issues = result["data_quality_issues"]

    assert len(issues) == len(set(issues))


def test_feature_column_mismatch_raises_runtime_error(
    target,
    cleaned_data,
    collection_result,
    monkeypatch,
):
    monkeypatch.setattr(
        fe,
        "FEATURE_COLUMNS",
        ("unexpected_feature",),
    )

    with pytest.raises(RuntimeError):
        run_engineering(
            target,
            cleaned_data,
            collection_result,
        )


def test_ct_ignores_invalid_and_empty_issuers():
    reference_time = datetime(2024, 1, 1, tzinfo=timezone.utc)

    collection_result = {
        "envelope": {
            "sources": ["certificate_transparency"]
        },
        "certificate_transparency": {
            "certificates": [
                {
                    "id": 1,
                    "issuer": "",
                    "common_name": "example.com",
                    "not_before": "2023-12-31T00:00:00Z",
                },
                {
                    "id": 2,
                    "issuer": 123,
                    "common_name": "www.example.com",
                    "not_before": "2023-12-30T00:00:00Z",
                },
            ]
        },
    }

    features, evidence = fe._get_ct_features(
        collection_result,
        reference_time,
        [],
    )

    assert features["ct_unique_issuer_count"] == 0
    assert features["ct_unique_name_count"] == 2
    assert isinstance(evidence, list)


def test_ct_certificate_older_than_90_days():
    reference_time = datetime(2024, 1, 1, tzinfo=timezone.utc)

    collection_result = {
        "envelope": {
            "sources": ["certificate_transparency"]
        },
        "certificate_transparency": {
            "certificates": [
                {
                    "id": 1,
                    "issuer": "Example CA",
                    "common_name": "example.com",
                    "not_before": "2023-09-01T00:00:00Z",
                }
            ]
        },
    }

    features, evidence = fe._get_ct_features(
        collection_result,
        reference_time,
        [],
    )

    assert features["ct_recent_30_days_count"] == 0
    assert features["ct_recent_90_days_count"] == 0
    assert features["ct_oldest_certificate_age_days"] == 122
    assert isinstance(evidence, list)


def test_engineering_uses_default_reference_time(
    target,
    cleaned_data,
    collection_result,
):
    result = fe.engineer_domain_features(
        cleaned_data=cleaned_data,
        target=target,
        collection_result=collection_result,
        reference_time=None,
    )

    assert isinstance(result, dict)
    assert "features" in result
    assert "evidence" in result
