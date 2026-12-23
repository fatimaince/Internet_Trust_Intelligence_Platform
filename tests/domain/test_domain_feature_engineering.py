from datetime import datetime, timezone

import pytest

from modules.domain.cleaner import clean_domain_raw_data
from modules.domain.feature_engineering import engineer_domain_features
from modules.domain.raw_data import create_domain_raw_data


def create_test_data():
    """Testlerde kullanmak için örnek domain verisi hazırlar."""
    data = create_domain_raw_data()

    data["rdap"].update({
        "registration_date": "2020-01-01T00:00:00Z",
        "expiration_date": "2027-01-01T00:00:00Z",
        "registrar": "Example Registrar",
        "domain_age_days": None,
    })

    data["dns"].update({
        "A": ["192.0.2.1"],
        "AAAA": [],
        "NS": ["ns1.example.com"],
        "MX": ["mail.example.com"],
        "TXT": [],
    })

    data["tls"].update({
        "issuer": "Example CA",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_to": "2027-01-01T00:00:00Z",
    })

    return data


def test_engineer_domain_features():
    """Domain özelliklerinin doğru hesaplandığını kontrol eder."""
    raw_data = create_test_data()
    cleaned_data = clean_domain_raw_data(raw_data)

    reference_time = datetime(2026, 12, 1, tzinfo=timezone.utc)

    features = engineer_domain_features(cleaned_data, reference_time)

    assert features["domain_age_days"] == 2526
    assert features["days_until_expiration"] == 31
    assert features["is_expired"] is False
    assert features["ssl_days_remaining"] == 31
    assert features["ssl_is_expired"] is False
    assert features["dns_record_count"] == 3
    assert features["has_mx_record"] is True
    assert features["has_ns_record"] is True


def test_engineer_domain_features_with_missing_dates():
    """Tarih bilgileri olmadığında None döndüğünü kontrol eder."""
    raw_data = create_test_data()

    raw_data["rdap"]["registration_date"] = None
    raw_data["rdap"]["expiration_date"] = None
    raw_data["tls"]["valid_to"] = None

    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert features["domain_age_days"] is None
    assert features["days_until_expiration"] is None
    assert features["is_expired"] is None
    assert features["ssl_days_remaining"] is None
    assert features["ssl_is_expired"] is None


def test_engineer_domain_features_with_expired_dates():
    """Süresi dolmuş domain ve SSL sertifikasını kontrol eder."""
    raw_data = create_test_data()

    raw_data["rdap"]["expiration_date"] = "2026-01-01T00:00:00Z"
    raw_data["tls"]["valid_to"] = "2026-01-01T00:00:00Z"

    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert features["is_expired"] is True
    assert features["ssl_is_expired"] is True
    assert features["days_until_expiration"] < 0
    assert features["ssl_days_remaining"] < 0


def test_engineer_domain_features_does_not_change_input():
    """Hesaplama yapılırken giriş verisinin değişmediğini kontrol eder."""
    raw_data = create_test_data()
    cleaned_data = clean_domain_raw_data(raw_data)
    original_data = cleaned_data.copy()

    engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert cleaned_data == original_data


def test_engineer_domain_features_with_empty_dns():
    """DNS kayıtları boş olduğunda sonuçların doğru olduğunu kontrol eder."""
    raw_data = create_test_data()

    for record_type in raw_data["dns"]:
        raw_data["dns"][record_type] = []

    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert features["dns_record_count"] == 0
    assert features["has_mx_record"] is False
    assert features["has_ns_record"] is False
    assert features["dns_a_record_count"] == 0
    assert features["dns_aaaa_record_count"] == 0
    assert features["dns_ns_record_count"] == 0
    assert features["dns_mx_record_count"] == 0
    assert features["dns_txt_record_count"] == 0


def test_domain_expiration_with_less_than_one_day_remaining():
    """Bitişe bir günden az kaldığında kalan günü kontrol eder."""
    raw_data = create_test_data()
    raw_data["rdap"]["expiration_date"] = "2026-12-02T00:00:00Z"

    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, 1, 0, tzinfo=timezone.utc),
    )

    assert features["days_until_expiration"] == 1
    assert features["is_expired"] is False


def test_domain_expiration_at_exact_time():
    """Domainin tam bitiş anında süresinin dolduğunu kontrol eder."""
    raw_data = create_test_data()
    raw_data["rdap"]["expiration_date"] = "2026-12-01T00:00:00Z"

    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc),
    )

    assert features["is_expired"] is True


def test_engineer_domain_features_rejects_naive_reference_time():
    """Saat dilimi olmayan referans zamanının reddedildiğini kontrol eder."""
    raw_data = create_test_data()
    cleaned_data = clean_domain_raw_data(raw_data)

    with pytest.raises(ValueError):
        engineer_domain_features(
            cleaned_data,
            datetime(2026, 12, 1),
        )


def test_engineer_domain_features_with_future_registration_date():
    """Gelecekteki kayıt tarihinin negatif yaş oluşturmadığını kontrol eder."""
    raw_data = create_test_data()
    raw_data["rdap"]["registration_date"] = "2027-01-01T00:00:00Z"

    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert features["domain_age_days"] == 0


def test_domain_age_category():
    """Domain yaşına göre doğru kategorinin seçildiğini kontrol eder."""
    raw_data = create_test_data()
    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert features["domain_age_category"] == "old"


def test_domain_age_category_with_missing_date():
    """Kayıt tarihi olmadığında yaş kategorisinin None olduğunu kontrol eder."""
    raw_data = create_test_data()
    raw_data["rdap"]["registration_date"] = None

    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert features["domain_age_category"] is None


def test_dns_record_counts_by_type():
    """DNS kayıtlarını türlerine göre ayrı ayrı sayar."""
    raw_data = create_test_data()
    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert features["dns_a_record_count"] == 1
    assert features["dns_aaaa_record_count"] == 0
    assert features["dns_ns_record_count"] == 1
    assert features["dns_mx_record_count"] == 1
    assert features["dns_txt_record_count"] == 0


@pytest.mark.parametrize(
    ("domain_age", "expected_category"),
    [
        (364, "new"),
        (365, "medium"),
        (1094, "medium"),
        (1095, "old"),
    ],
)
def test_domain_age_category_boundaries(domain_age, expected_category):
    """Yaş kategorilerinin sınır değerlerini kontrol eder."""
    raw_data = create_test_data()
    raw_data["rdap"]["domain_age_days"] = domain_age

    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert features["domain_age_category"] == expected_category


def test_engineer_domain_features_rejects_naive_date():
    """Saat dilimi olmayan domain tarihinin reddedildiğini kontrol eder."""
    raw_data = create_test_data()
    raw_data["rdap"]["registration_date"] = "2020-01-01T00:00:00"

    with pytest.raises(ValueError):
        clean_domain_raw_data(raw_data)


def test_dns_record_counts_with_multiple_records():
    """Birden fazla DNS kaydı olduğunda sayımların doğru olduğunu kontrol eder."""
    raw_data = create_test_data()

    raw_data["dns"]["A"] = [
        "192.0.2.1",
        "192.0.2.2",
    ]
    raw_data["dns"]["MX"] = [
        "mail1.example.com",
        "mail2.example.com",
    ]

    cleaned_data = clean_domain_raw_data(raw_data)

    features = engineer_domain_features(
        cleaned_data,
        datetime(2026, 12, 1, tzinfo=timezone.utc),
    )

    assert features["dns_a_record_count"] == 2
    assert features["dns_mx_record_count"] == 2
    assert features["dns_record_count"] == 5
