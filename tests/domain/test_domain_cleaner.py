"""Domain veri temizleme testleri."""

from copy import deepcopy

import pytest

from backend.modules.domain.cleaner import clean_domain_raw_data
from backend.modules.domain.raw_data import (
    DomainRawDataError,
    create_domain_raw_data,
)


@pytest.fixture
def raw_data():
    """Temizleme testleri için örnek ham veri oluşturur."""
    data = create_domain_raw_data()

    data["rdap"].update(
        {
            "registration_date": "2020-01-01T00:00:00+00:00",
            "expiration_date": "2030-01-01T00:00:00+00:00",
            "registrar": "  Example Registrar  ",
            "domain_age_days": 2000,
        }
    )

    data["dns"].update(
        {
            "A": [" 192.0.2.1 ", "192.0.2.1", "", "192.0.2.2"],
            "AAAA": [" 2001:db8::1 ", "2001:db8::1"],
            "NS": [" ns1.example.com ", "ns1.example.com", " "],
            "MX": [" mail.example.com ", "mail.example.com"],
            "TXT": ['  "v=spf1 include:example.com"  ', "", " "],
        }
    )

    data["tls"].update(
        {
            "issuer": "  Example CA  ",
            "valid_from": "2025-01-01T00:00:00+00:00",
            "valid_to": "2026-01-01T00:00:00+00:00",
        }
    )

    return data


def test_clean_domain_raw_data_normalizes_text_fields(raw_data):
    cleaned = clean_domain_raw_data(raw_data)

    assert cleaned["rdap"]["registrar"] == "Example Registrar"
    assert cleaned["tls"]["issuer"] == "Example CA"


def test_clean_domain_raw_data_normalizes_dns_records(raw_data):
    cleaned = clean_domain_raw_data(raw_data)

    assert cleaned["dns"]["A"] == ["192.0.2.1", "192.0.2.2"]
    assert cleaned["dns"]["AAAA"] == ["2001:db8::1"]
    assert cleaned["dns"]["NS"] == ["ns1.example.com"]
    assert cleaned["dns"]["MX"] == ["mail.example.com"]


def test_clean_domain_raw_data_preserves_txt_content(raw_data):
    cleaned = clean_domain_raw_data(raw_data)

    assert cleaned["dns"]["TXT"] == ['  "v=spf1 include:example.com"  ']


def test_clean_domain_raw_data_converts_empty_text_to_none(raw_data):
    raw_data["rdap"]["registrar"] = "   "
    raw_data["tls"]["issuer"] = ""

    cleaned = clean_domain_raw_data(raw_data)

    assert cleaned["rdap"]["registrar"] is None
    assert cleaned["tls"]["issuer"] is None


def test_clean_domain_raw_data_preserves_dates_and_domain_age(raw_data):
    cleaned = clean_domain_raw_data(raw_data)

    assert cleaned["rdap"]["registration_date"] == "2020-01-01T00:00:00+00:00"
    assert cleaned["rdap"]["expiration_date"] == "2030-01-01T00:00:00+00:00"
    assert cleaned["rdap"]["domain_age_days"] == 2000
    assert cleaned["tls"]["valid_from"] == "2025-01-01T00:00:00+00:00"
    assert cleaned["tls"]["valid_to"] == "2026-01-01T00:00:00+00:00"


def test_clean_domain_raw_data_does_not_modify_input(raw_data):
    original = deepcopy(raw_data)

    clean_domain_raw_data(raw_data)

    assert raw_data == original


def test_clean_domain_raw_data_returns_independent_result(raw_data):
    cleaned = clean_domain_raw_data(raw_data)

    cleaned["dns"]["A"].append("192.0.2.99")

    assert "192.0.2.99" not in raw_data["dns"]["A"]


def test_clean_domain_raw_data_preserves_none_and_empty_lists():
    data = create_domain_raw_data()

    cleaned = clean_domain_raw_data(data)

    assert cleaned["rdap"]["registrar"] is None
    assert cleaned["tls"]["issuer"] is None
    assert cleaned["dns"]["A"] == []
    assert cleaned["dns"]["TXT"] == []


def test_clean_domain_raw_data_rejects_invalid_schema(raw_data):
    raw_data["rdap"]["unexpected"] = "value"

    with pytest.raises(DomainRawDataError):
        clean_domain_raw_data(raw_data)


def test_clean_domain_raw_data_rejects_invalid_dns_record(raw_data):
    raw_data["dns"]["A"] = ["192.0.2.1", None]

    with pytest.raises(DomainRawDataError):
        clean_domain_raw_data(raw_data)
