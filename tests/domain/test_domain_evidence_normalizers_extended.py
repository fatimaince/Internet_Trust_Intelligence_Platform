import pytest

from modules.domain.evidence.normalizers import (
    MAX_DNS_RECORDS_PER_TYPE,
    MAX_CT_CERTIFICATES_PER_FINDING,
    limit_list,
    build_dns_raw,
    build_ct_raw,
    build_source_raw,
)

from modules.domain.evidence.sources import (
    RDAP,
    DNS,
    TLS,
    CERTIFICATE_TRANSPARENCY,
)


# ---------------------------------------------------------
# limit_list TESTLERİ
# ---------------------------------------------------------

def test_limit_list_normal_list():
    values = ["a", "b", "c"]

    selected, omitted = limit_list(values, 2)

    assert selected == ["a", "b"]
    assert omitted == 1


def test_limit_list_empty_list():
    selected, omitted = limit_list([], 10)

    assert selected == []
    assert omitted == 0


def test_limit_list_non_list_values():
    invalid_values = [
        None,
        "example.com",
        123,
        {"key": "value"},
        ("a", "b"),
    ]

    for value in invalid_values:
        selected, omitted = limit_list(value, 10)

        assert selected == []
        assert omitted == 0


def test_limit_list_exact_limit():
    values = list(range(5))

    selected, omitted = limit_list(values, 5)

    assert selected == values
    assert omitted == 0


def test_limit_list_zero_limit():
    selected, omitted = limit_list(["a", "b", "c"], 0)

    assert selected == []
    assert omitted == 3


# ---------------------------------------------------------
# DNS NORMALIZATION TESTLERİ
# ---------------------------------------------------------

def test_build_dns_raw_all_supported_record_types():
    dns_data = {
        "A": ["192.0.2.1"],
        "AAAA": ["2001:db8::1"],
        "NS": ["ns1.example.com"],
        "MX": ["mail.example.com"],
        "TXT": ["v=spf1 -all"],
        "DS": ["12345 13 2 ABCDEF"],
        "UNKNOWN": ["ignored"],
    }

    result = build_dns_raw(dns_data)

    assert result == {
        "A": ["192.0.2.1"],
        "AAAA": ["2001:db8::1"],
        "NS": ["ns1.example.com"],
        "MX": ["mail.example.com"],
        "TXT": ["v=spf1 -all"],
        "DS": ["12345 13 2 ABCDEF"],
    }

    assert "UNKNOWN" not in result


def test_build_dns_raw_ignores_non_list_records():
    dns_data = {
        "A": "192.0.2.1",
        "AAAA": None,
        "NS": {"server": "ns1.example.com"},
        "MX": 123,
        "TXT": ["valid-record"],
    }

    result = build_dns_raw(dns_data)

    assert result == {
        "TXT": ["valid-record"],
    }


def test_build_dns_raw_empty_input():
    assert build_dns_raw({}) == {}


def test_build_dns_raw_limits_records_per_type():
    dns_data = {
        record_type: [
            f"{record_type}-{index}"
            for index in range(MAX_DNS_RECORDS_PER_TYPE + 5)
        ]
        for record_type in ("A", "AAAA", "NS", "MX", "TXT", "DS")
    }

    result = build_dns_raw(dns_data)

    for record_type in ("A", "AAAA", "NS", "MX", "TXT", "DS"):
        assert len(result[record_type]) == MAX_DNS_RECORDS_PER_TYPE

    assert result["_omitted_records"] == {
        "A": 5,
        "AAAA": 5,
        "NS": 5,
        "MX": 5,
        "TXT": 5,
        "DS": 5,
    }


def test_build_dns_raw_does_not_add_omitted_when_under_limit():
    result = build_dns_raw({
        "A": ["192.0.2.1"],
        "NS": ["ns1.example.com"],
    })

    assert "_omitted_records" not in result


# ---------------------------------------------------------
# CERTIFICATE TRANSPARENCY TESTLERİ
# ---------------------------------------------------------

def test_build_ct_raw_valid_certificates():
    collection_result = {
        "certificate_transparency": {
            "certificates": [
                {
                    "id": 123,
                    "common_name": "example.com",
                    "name_value": "example.com",
                    "issuer": "Example CA",
                    "not_before": "2026-01-01",
                    "not_after": "2027-01-01",
                }
            ]
        }
    }

    result = build_ct_raw(collection_result)

    assert result is not None
    assert len(result["certificates"]) == 1
    assert result["certificates"][0]["common_name"] == "example.com"


@pytest.mark.parametrize(
    "collection_result",
    [
        {},
        {"certificate_transparency": None},
        {"certificate_transparency": "invalid"},
        {"certificate_transparency": []},
        {"certificate_transparency": {"certificates": None}},
        {"certificate_transparency": {"certificates": "invalid"}},
    ],
)
def test_build_ct_raw_invalid_input(collection_result):
    assert build_ct_raw(collection_result) is None


def test_build_ct_raw_ignores_non_mapping_certificates():
    collection_result = {
        "certificate_transparency": {
            "certificates": [
                "invalid",
                None,
                123,
                {
                    "id": 1,
                    "common_name": "example.com",
                },
            ]
        }
    }

    result = build_ct_raw(collection_result)

    assert result is not None
    assert result["certificates"] == [
        {
            "id": 1,
            "common_name": "example.com",
        }
    ]


def test_build_ct_raw_only_keeps_allowed_fields():
    collection_result = {
        "certificate_transparency": {
            "certificates": [
                {
                    "id": 1,
                    "common_name": "example.com",
                    "issuer": "Example CA",
                    "private_field": "must-not-be-included",
                    "another_field": 123,
                }
            ]
        }
    }

    result = build_ct_raw(collection_result)

    assert result["certificates"] == [
        {
            "id": 1,
            "common_name": "example.com",
            "issuer": "Example CA",
        }
    ]

    assert "private_field" not in result["certificates"][0]


def test_build_ct_raw_limits_certificate_count():
    certificates = [
        {
            "id": index,
            "common_name": f"domain-{index}.com",
        }
        for index in range(MAX_CT_CERTIFICATES_PER_FINDING + 4)
    ]

    result = build_ct_raw({
        "certificate_transparency": {
            "certificates": certificates
        }
    })

    assert len(result["certificates"]) == MAX_CT_CERTIFICATES_PER_FINDING
    assert result["omitted_certificate_count"] == 4


def test_build_ct_raw_does_not_add_omitted_count_under_limit():
    result = build_ct_raw({
        "certificate_transparency": {
            "certificates": [
                {"id": 1},
                {"id": 2},
            ]
        }
    })

    assert "omitted_certificate_count" not in result


def test_build_ct_raw_empty_certificates():
    result = build_ct_raw({
        "certificate_transparency": {
            "certificates": []
        }
    })

    assert result == {"certificates": []}


# ---------------------------------------------------------
# SOURCE ROUTING TESTLERİ
# ---------------------------------------------------------

def test_build_source_raw_rdap():
    envelope = {
        "raw_data": {
            "rdap": {
                "registration_date": "2020-01-01",
                "expiration_date": "2027-01-01",
                "registrar": "Example Registrar",
                "domain_age_days": 2000,
                "unknown_field": "ignored",
            }
        }
    }

    result = build_source_raw(RDAP, envelope, {})

    assert result == {
        "registration_date": "2020-01-01",
        "expiration_date": "2027-01-01",
        "registrar": "Example Registrar",
        "domain_age_days": 2000,
    }


def test_build_source_raw_dns():
    envelope = {
        "raw_data": {
            "dns": {
                "A": ["192.0.2.1"],
                "NS": ["ns1.example.com"],
            }
        }
    }

    result = build_source_raw(DNS, envelope, {})

    assert result == {
        "A": ["192.0.2.1"],
        "NS": ["ns1.example.com"],
    }


def test_build_source_raw_tls():
    envelope = {
        "raw_data": {
            "tls": {
                "issuer": "Example CA",
                "valid_from": "2026-01-01",
                "valid_to": "2027-01-01",
                "unknown_field": "ignored",
            }
        }
    }

    result = build_source_raw(TLS, envelope, {})

    assert result == {
        "issuer": "Example CA",
        "valid_from": "2026-01-01",
        "valid_to": "2027-01-01",
    }


def test_build_source_raw_certificate_transparency():
    collection_result = {
        "certificate_transparency": {
            "certificates": [
                {"id": 1, "common_name": "example.com"}
            ]
        }
    }

    result = build_source_raw(
        CERTIFICATE_TRANSPARENCY,
        {"raw_data": {}},
        collection_result,
    )

    assert result == {
        "certificates": [
            {"id": 1, "common_name": "example.com"}
        ]
    }


@pytest.mark.parametrize(
    "source_code",
    [RDAP, DNS, TLS],
)
def test_build_source_raw_missing_source_section(source_code):
    result = build_source_raw(
        source_code,
        {"raw_data": {}},
        {},
    )

    assert result is None


@pytest.mark.parametrize(
    "raw_data",
    [
        None,
        "invalid",
        [],
        123,
    ],
)
def test_build_source_raw_invalid_raw_data(raw_data):
    result = build_source_raw(
        RDAP,
        {"raw_data": raw_data},
        {},
    )

    assert result is None


def test_build_source_raw_unknown_source():
    result = build_source_raw(
        "unknown_source",
        {"raw_data": {}},
        {},
    )

    assert result is None


@pytest.mark.parametrize(
    "source_code",
    [RDAP, DNS, TLS],
)
def test_build_source_raw_invalid_section_type(source_code):
    key = {
        RDAP: "rdap",
        DNS: "dns",
        TLS: "tls",
    }[source_code]

    envelope = {
        "raw_data": {
            key: ["invalid-section"],
        }
    }

    result = build_source_raw(source_code, envelope, {})

    assert result is None
