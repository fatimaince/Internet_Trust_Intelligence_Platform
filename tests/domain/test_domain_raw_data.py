
"""Domain ham veri modülü için temel birim testleri."""

from copy import deepcopy

import pytest

from modules.domain.raw_data import (
    DomainRawDataError,
    create_domain_raw_data,
    validate_domain_raw_data,
    update_rdap_data,
    update_dns_data,
    update_tls_data,
)


@pytest.fixture
def raw_data():
    """Her test için yeni bir Domain ham verisi oluşturur."""
    return create_domain_raw_data()


def test_create_domain_raw_data():
    """Boş Domain verisinin ortak şablona uygun oluşturulduğunu kontrol eder."""
    data = create_domain_raw_data()

    assert set(data) == {"rdap", "dns", "tls"}
    assert data["rdap"]["registrar"] is None
    assert data["dns"]["A"] == []
    assert data["tls"]["issuer"] is None


def test_create_domain_raw_data_independently():
    """Yeni verilerin birbirinden bağımsız olduğunu kontrol eder."""
    first = create_domain_raw_data()
    second = create_domain_raw_data()

    first["dns"]["A"].append("192.0.2.1")

    assert second["dns"]["A"] == []


def test_validate_valid_raw_data(raw_data):
    """Geçerli ham verinin doğrulamadan geçtiğini kontrol eder."""
    result = validate_domain_raw_data(raw_data)

    assert result == raw_data
    assert result is not raw_data


@pytest.mark.parametrize(
    "section",
    ["rdap", "dns", "tls"],
)
def test_validate_rejects_missing_section(raw_data, section):
    """Eksik bir ana bölümün reddedildiğini kontrol eder."""
    del raw_data[section]

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_extra_field(raw_data):
    """Beklenmeyen alanların reddedildiğini kontrol eder."""
    raw_data["rdap"]["unknown"] = "value"

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_invalid_rdap_date(raw_data):
    """Geçersiz RDAP tarihinin reddedildiğini kontrol eder."""
    raw_data["rdap"]["registration_date"] = "invalid-date"

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_invalid_domain_age(raw_data):
    """Negatif domain yaşının reddedildiğini kontrol eder."""
    raw_data["rdap"]["domain_age_days"] = -1

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_invalid_dns_record(raw_data):
    """Metin olmayan DNS kayıtlarının reddedildiğini kontrol eder."""
    raw_data["dns"]["A"] = ["192.0.2.1", 123]

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_invalid_tls_date(raw_data):
    """Geçersiz TLS tarihinin reddedildiğini kontrol eder."""
    raw_data["tls"]["valid_from"] = "invalid-date"

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_update_rdap_data(raw_data):
    """RDAP alanlarının doğru güncellendiğini kontrol eder."""
    update_rdap_data(
        raw_data,
        registrar="Example Registrar",
        domain_age_days=100,
    )

    assert raw_data["rdap"]["registrar"] == "Example Registrar"
    assert raw_data["rdap"]["domain_age_days"] == 100


def test_update_rdap_data_preserves_unset_fields(raw_data):
    """Güncelleme isteğinde gönderilmeyen alanların korunduğunu kontrol eder."""
    raw_data["rdap"]["registrar"] = "Example Registrar"

    update_rdap_data(raw_data, domain_age_days=100)

    assert raw_data["rdap"]["registrar"] == "Example Registrar"


def test_update_dns_data(raw_data):
    """DNS kayıtlarının doğru güncellendiğini kontrol eder."""
    update_dns_data(
        raw_data,
        {
            "A": ["192.0.2.1"],
            "NS": ["ns1.example.com"],
        },
    )

    assert raw_data["dns"]["A"] == ["192.0.2.1"]
    assert raw_data["dns"]["NS"] == ["ns1.example.com"]


def test_update_tls_data(raw_data):
    """TLS alanlarının doğru güncellendiğini kontrol eder."""
    update_tls_data(
        raw_data,
        issuer="Example CA",
        valid_from="2025-01-01T00:00:00Z",
    )

    assert raw_data["tls"]["issuer"] == "Example CA"
    assert raw_data["tls"]["valid_from"] == "2025-01-01T00:00:00Z"


def test_update_can_clear_value(raw_data):
    """None gönderildiğinde mevcut değerin temizlendiğini kontrol eder."""
    raw_data["rdap"]["registrar"] = "Example Registrar"

    update_rdap_data(raw_data, registrar=None)

    assert raw_data["rdap"]["registrar"] is None


def test_invalid_update_does_not_change_existing_data(raw_data):
    """Hatalı güncellemenin mevcut veriyi değiştirmediğini kontrol eder."""
    original = deepcopy(raw_data)

    with pytest.raises(DomainRawDataError):
        update_rdap_data(
            raw_data,
            registrar="Example Registrar",
            domain_age_days=-1,
        )

    assert raw_data == original
