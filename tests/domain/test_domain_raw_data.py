"""Domain ham veri modülü için birim testleri."""

from copy import deepcopy
from types import MappingProxyType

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


# --------------------------------------------------
# Temel oluşturma testleri
# --------------------------------------------------

def test_create_domain_raw_data():
    data = create_domain_raw_data()

    assert set(data) == {"rdap", "dns", "tls"}
    assert data["rdap"]["registrar"] is None
    assert data["dns"]["A"] == []
    assert data["tls"]["issuer"] is None


def test_create_domain_raw_data_independently():
    first = create_domain_raw_data()
    second = create_domain_raw_data()

    first["dns"]["A"].append("192.0.2.1")

    assert second["dns"]["A"] == []


# --------------------------------------------------
# Veri doğrulama testleri
# --------------------------------------------------

def test_validate_valid_raw_data(raw_data):
    result = validate_domain_raw_data(raw_data)

    assert result == raw_data
    assert result is not raw_data


@pytest.mark.parametrize("section", ["rdap", "dns", "tls"])
def test_validate_rejects_missing_section(raw_data, section):
    del raw_data[section]

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_extra_field(raw_data):
    raw_data["rdap"]["unknown"] = "value"

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_invalid_rdap_date(raw_data):
    raw_data["rdap"]["registration_date"] = "invalid-date"

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_invalid_domain_age(raw_data):
    raw_data["rdap"]["domain_age_days"] = -1

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_invalid_dns_record(raw_data):
    raw_data["dns"]["A"] = ["192.0.2.1", 123]

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_invalid_tls_date(raw_data):
    raw_data["tls"]["valid_from"] = "invalid-date"

    with pytest.raises(DomainRawDataError):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_non_mapping_input():
    with pytest.raises(DomainRawDataError, match="mapping"):
        validate_domain_raw_data([])


@pytest.mark.parametrize("section", ["rdap", "dns", "tls"])
def test_validate_rejects_non_mapping_section(raw_data, section):
    raw_data[section] = []

    with pytest.raises(DomainRawDataError, match="mapping"):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_non_string_registrar(raw_data):
    raw_data["rdap"]["registrar"] = 123

    with pytest.raises(DomainRawDataError, match="metin veya None"):
        validate_domain_raw_data(raw_data)


@pytest.mark.parametrize(
    "field",
    ["registration_date", "expiration_date"],
)
def test_validate_rejects_non_string_rdap_date(raw_data, field):
    raw_data["rdap"][field] = 123

    with pytest.raises(DomainRawDataError, match="ISO tarih metni"):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_timezone_naive_date(raw_data):
    raw_data["rdap"]["registration_date"] = "2025-01-01T12:00:00"

    with pytest.raises(DomainRawDataError, match="saat dilimi"):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_boolean_domain_age(raw_data):
    raw_data["rdap"]["domain_age_days"] = True

    with pytest.raises(DomainRawDataError, match="tam sayı"):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_float_domain_age(raw_data):
    raw_data["rdap"]["domain_age_days"] = 10.5

    with pytest.raises(DomainRawDataError, match="tam sayı"):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_non_list_dns_records(raw_data):
    raw_data["dns"]["A"] = "192.0.2.1"

    with pytest.raises(DomainRawDataError, match="liste olmalıdır"):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_non_string_tls_issuer(raw_data):
    raw_data["tls"]["issuer"] = 123

    with pytest.raises(DomainRawDataError, match="metin veya None"):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_non_string_tls_date(raw_data):
    raw_data["tls"]["valid_from"] = 123

    with pytest.raises(DomainRawDataError, match="ISO tarih metni"):
        validate_domain_raw_data(raw_data)


def test_validate_rejects_timezone_naive_tls_date(raw_data):
    raw_data["tls"]["valid_to"] = "2026-01-01T12:00:00"

    with pytest.raises(DomainRawDataError, match="saat dilimi"):
        validate_domain_raw_data(raw_data)


def test_validate_returns_independent_nested_data(raw_data):
    result = validate_domain_raw_data(raw_data)

    result["dns"]["A"].append("192.0.2.1")

    assert raw_data["dns"]["A"] == []


# --------------------------------------------------
# Güncelleme hedefi doğrulama testleri
# --------------------------------------------------

def test_update_rejects_immutable_outer_mapping(raw_data):
    immutable = MappingProxyType(raw_data)

    with pytest.raises(
        DomainRawDataError,
        match="değiştirilebilir mapping",
    ):
        update_rdap_data(immutable, registrar="Example")


@pytest.mark.parametrize("section", ["rdap", "dns", "tls"])
def test_update_rejects_immutable_section(raw_data, section):
    raw_data[section] = MappingProxyType(raw_data[section])

    with pytest.raises(DomainRawDataError, match="değiştirilebilir"):
        update_rdap_data(raw_data, registrar="Example")


# --------------------------------------------------
# RDAP güncelleme testleri
# --------------------------------------------------

def test_update_rdap_data(raw_data):
    update_rdap_data(
        raw_data,
        registrar="Example Registrar",
        domain_age_days=100,
    )

    assert raw_data["rdap"]["registrar"] == "Example Registrar"
    assert raw_data["rdap"]["domain_age_days"] == 100


def test_update_rdap_data_preserves_unset_fields(raw_data):
    raw_data["rdap"]["registrar"] = "Example Registrar"

    update_rdap_data(raw_data, domain_age_days=100)

    assert raw_data["rdap"]["registrar"] == "Example Registrar"


def test_update_can_clear_value(raw_data):
    raw_data["rdap"]["registrar"] = "Example Registrar"

    update_rdap_data(raw_data, registrar=None)

    assert raw_data["rdap"]["registrar"] is None


def test_invalid_update_does_not_change_existing_data(raw_data):
    original = deepcopy(raw_data)

    with pytest.raises(DomainRawDataError):
        update_rdap_data(
            raw_data,
            registrar="Example Registrar",
            domain_age_days=-1,
        )

    assert raw_data == original


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("registration_date", "invalid-date"),
        ("expiration_date", 123),
        ("registrar", 123),
        ("domain_age_days", -1),
        ("domain_age_days", True),
    ],
)
def test_update_rdap_rejects_invalid_values_without_mutation(
    raw_data,
    field,
    value,
):
    original = deepcopy(raw_data)

    updates = {"registrar": "New Registrar"}
    updates[field] = value

    with pytest.raises(DomainRawDataError):
        update_rdap_data(raw_data, **updates)

    assert raw_data == original


def test_update_rdap_accepts_timezone_aware_dates(raw_data):
    update_rdap_data(
        raw_data,
        registration_date="2025-01-01T00:00:00Z",
        expiration_date="2027-01-01T00:00:00+03:00",
    )

    assert raw_data["rdap"]["registration_date"] == "2025-01-01T00:00:00Z"
    assert raw_data["rdap"]["expiration_date"] == "2027-01-01T00:00:00+03:00"


# --------------------------------------------------
# DNS güncelleme testleri
# --------------------------------------------------

def test_update_dns_data(raw_data):
    update_dns_data(
        raw_data,
        {
            "A": ["192.0.2.1"],
            "NS": ["ns1.example.com"],
        },
    )

    assert raw_data["dns"]["A"] == ["192.0.2.1"]
    assert raw_data["dns"]["NS"] == ["ns1.example.com"]


@pytest.mark.parametrize(
    ("records", "message"),
    [
        ([], "mapping"),
        ({1: ["192.0.2.1"]}, "anahtarı metin"),
        ({"UNKNOWN": ["value"]}, "Bilinmeyen DNS"),
        (
            {"A": ["192.0.2.1"], "a": ["192.0.2.2"]},
            "Yinelenen DNS",
        ),
        ({"A": "192.0.2.1"}, "liste olmalıdır"),
        ({"A": ["192.0.2.1", 123]}, "tamamı metin"),
    ],
)
def test_update_dns_rejects_invalid_records_without_mutation(
    raw_data,
    records,
    message,
):
    original = deepcopy(raw_data)

    with pytest.raises(DomainRawDataError, match=message):
        update_dns_data(raw_data, records)

    assert raw_data == original


def test_update_dns_normalizes_record_type_case(raw_data):
    update_dns_data(
        raw_data,
        {
            "a": ["192.0.2.1"],
            "mx": ["mail.example.com"],
        },
    )

    assert raw_data["dns"]["A"] == ["192.0.2.1"]
    assert raw_data["dns"]["MX"] == ["mail.example.com"]


# --------------------------------------------------
# TLS güncelleme testleri
# --------------------------------------------------

def test_update_tls_data(raw_data):
    update_tls_data(
        raw_data,
        issuer="Example CA",
        valid_from="2025-01-01T00:00:00Z",
    )

    assert raw_data["tls"]["issuer"] == "Example CA"
    assert raw_data["tls"]["valid_from"] == "2025-01-01T00:00:00Z"


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"issuer": 123}, "metin veya None"),
        ({"valid_from": "invalid-date"}, "geçerli bir ISO tarih"),
        ({"valid_to": 123}, "ISO tarih metni"),
        (
            {"valid_from": "2025-01-01T00:00:00"},
            "saat dilimi",
        ),
    ],
)
def test_update_tls_rejects_invalid_values_without_mutation(
    raw_data,
    kwargs,
    message,
):
    original = deepcopy(raw_data)

    updates = {"issuer": "New CA"}
    updates.update(kwargs)

    with pytest.raises(DomainRawDataError, match=message):
        update_tls_data(raw_data, **updates)

    assert raw_data == original


def test_update_tls_can_clear_all_fields(raw_data):
    update_tls_data(
        raw_data,
        issuer=None,
        valid_from=None,
        valid_to=None,
    )

    assert raw_data["tls"] == {
        "issuer": None,
        "valid_from": None,
        "valid_to": None,
    }




# --------------------------------------------------


# --------------------------------------------------
# DNS anahtar doğrulama dalları
# --------------------------------------------------

from collections.abc import Mapping


class ChangingDNSMapping(Mapping):
    """Şema kontrolü ve dict dönüşümünde farklı anahtarlar sunar."""

    def __init__(self, later_keys):
        self._later_keys = list(later_keys)
        self._values = {
            "A": [],
            "AAAA": [],
            "NS": [],
            "MX": [],
            "TXT": [],
            123: [],
            "UNKNOWN": [],
            "a": [],
        }

    def __getitem__(self, key):
        return self._values[key]

    def __iter__(self):
        # İlk şema kontrolünde yalnızca beklenen alanlar görülür.
        return iter(("A", "AAAA", "NS", "MX", "TXT"))

    def __len__(self):
        return 5

    def keys(self):
        # dict(section) dönüşümünde özel anahtarlar görünür.
        return self._later_keys


def _raw_data_with_dns_mapping(dns_mapping):
    raw_data = create_domain_raw_data()
    raw_data["dns"] = dns_mapping
    return raw_data


def test_validate_domain_raw_data_rejects_non_string_dns_key():
    dns_mapping = ChangingDNSMapping(
        ["A", "AAAA", "NS", "MX", "TXT", 123]
    )

    with pytest.raises(DomainRawDataError, match="anahtarı metin"):
        validate_domain_raw_data(
            _raw_data_with_dns_mapping(dns_mapping)
        )


def test_validate_domain_raw_data_rejects_unknown_dns_key():
    dns_mapping = ChangingDNSMapping(
        ["A", "AAAA", "NS", "MX", "TXT", "UNKNOWN"]
    )

    with pytest.raises(DomainRawDataError, match="Bilinmeyen DNS"):
        validate_domain_raw_data(
            _raw_data_with_dns_mapping(dns_mapping)
        )


def test_validate_domain_raw_data_rejects_case_insensitive_duplicate_dns_keys():
    dns_mapping = ChangingDNSMapping(
        ["A", "AAAA", "NS", "MX", "TXT", "a"]
    )

    with pytest.raises(DomainRawDataError, match="benzersiz"):
        validate_domain_raw_data(
            _raw_data_with_dns_mapping(dns_mapping)
        )
