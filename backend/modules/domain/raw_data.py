
"""Domain ham verilerini oluşturma, doğrulama ve güncelleme yardımcıları.

Bu modül sağlayıcılardan gelen verileri ortak Domain şablonuna yerleştirir.
Yapısal ve tür doğrulamaları burada yapılır; anlamsal anomaliler sonraki
analiz katmanında incelenir.
Python 3.11 ve üzeri sürümler hedeflenmiştir.
"""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping
from copy import deepcopy
from datetime import datetime
from enum import Enum
from typing import Any

from common.envelope import empty_raw_data


class _Unset(Enum):
    """Bir alanın güncelleme isteğinde gönderilmediğini belirtir."""

    UNSET = object()


# _UNSET, ilgili alan için güncelleme isteği gönderilmediğini belirtir.
# None ise alanın mevcut değerinin bilinçli olarak temizlenmesini sağlar.
_UNSET = _Unset.UNSET

EXPECTED_SECTIONS = {
    "rdap": {
        "registration_date",
        "expiration_date",
        "registrar",
        "domain_age_days",
    },
    "dns": {"A", "AAAA", "NS", "MX", "TXT"},
    "tls": {"issuer", "valid_from", "valid_to"},
}


class DomainRawDataError(ValueError):
    """Domain ham verisi beklenen yapıya uymadığında yükseltilir."""


def create_domain_raw_data() -> dict[str, Any]:
    """Ortak envelope şablonundan yeni Domain ham verisi oluşturur."""
    return empty_raw_data("domain")


def _validate_optional_string(value: Any, field: str) -> None:
    """İsteğe bağlı metin alanını doğrular."""
    if value is not None and not isinstance(value, str):
        raise DomainRawDataError(f"{field} metin veya None olmalıdır.")


def _validate_optional_date(value: Any, field: str) -> None:
    """Saat dilimi içeren ISO tarih metnini doğrular."""
    if value is None:
        return

    if not isinstance(value, str):
        raise DomainRawDataError(f"{field} ISO tarih metni veya None olmalıdır.")

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise DomainRawDataError(f"{field} geçerli bir ISO tarih olmalıdır.") from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise DomainRawDataError(f"{field} saat dilimi bilgisi içermelidir.")


def _validate_domain_age(value: Any) -> None:
    """Domain yaşının negatif olmayan bir tam sayı olduğunu doğrular."""
    if value is None:
        return

    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise DomainRawDataError(
            "domain_age_days negatif olmayan bir tam sayı olmalıdır."
        )


def _validate_dns_records(value: Any, record_type: str) -> None:
    """DNS kayıtlarının metinlerden oluşan bir liste olduğunu doğrular."""
    if not isinstance(value, list):
        raise DomainRawDataError(f"DNS {record_type} kayıtları liste olmalıdır.")

    if any(not isinstance(record, str) for record in value):
        raise DomainRawDataError(
            f"DNS {record_type} kayıtlarının tamamı metin olmalıdır."
        )


def validate_domain_raw_data(raw_data: Mapping[str, Any]) -> dict[str, Any]:
    """Domain ham verisinin şema yapısını ve veri türlerini doğrular.

    Zorunlu alanların varlığı, beklenmeyen alanların bulunmaması ve
    değerlerin beklenen veri türlerinde olması kontrol edilir.
    Tarih sıralaması ve domain yaşı tutarlılığı gibi anlamsal
    kontroller sonraki analiz katmanının sorumluluğundadır.
    """
    if not isinstance(raw_data, Mapping):
        raise DomainRawDataError("Domain ham verisi bir mapping olmalıdır.")

    expected_sections = set(EXPECTED_SECTIONS)

    if set(raw_data) != expected_sections:
        missing = expected_sections - set(raw_data)
        extra = set(raw_data) - expected_sections
        raise DomainRawDataError(
            f"Domain bölümleri hatalı. Eksik: {missing}, Fazla: {extra}"
        )

    result: dict[str, Any] = {}

    for section_name, expected_fields in EXPECTED_SECTIONS.items():
        section = raw_data[section_name]

        if not isinstance(section, Mapping):
            raise DomainRawDataError(
                f"{section_name} bölümü mapping olmalıdır."
            )

        if section_name == "dns":
            required_dns_fields = expected_fields
            allowed_dns_fields = required_dns_fields | {"DS"}

            for key in section:
                if not isinstance(key, str):
                    raise DomainRawDataError(
                        "DNS kayıt türü anahtarı metin olmalıdır."
                    )

            normalized_keys = [key.upper() for key in section]

            if len(set(normalized_keys)) != len(normalized_keys):
                raise DomainRawDataError(
                    "DNS kayıt türleri büyük/küçük harf duyarsız benzersiz olmalıdır."
                )

            unknown = set(normalized_keys) - allowed_dns_fields
            if unknown:
                raise DomainRawDataError(
                    f"Bilinmeyen DNS kayıt türü: {sorted(unknown)}"
                )

            missing = required_dns_fields - set(normalized_keys)
            if missing:
                raise DomainRawDataError(
                    f"dns alanları hatalı. Eksik: {missing}, Fazla: set()"
                )

            # Mapping anahtarlarını normalize etmeden önce doğrula.
            keys = list(section.keys())

            for key in keys:
                if not isinstance(key, str):
                    raise DomainRawDataError(
                        "DNS kayıt türü anahtarı metin olmalıdır."
                    )

            normalized_keys = [key.upper() for key in keys]

            if len(set(normalized_keys)) != len(normalized_keys):
                raise DomainRawDataError(
                    "DNS kayıt türleri büyük/küçük harf duyarsız benzersiz olmalıdır."
                )

            unknown = set(normalized_keys) - allowed_dns_fields
            if unknown:
                raise DomainRawDataError(
                    f"Bilinmeyen DNS kayıt türü: {sorted(unknown)}"
                )

            result[section_name] = {
                normalized_keys[index]: section[key]
                for index, key in enumerate(keys)
            }
            continue

        if set(section) != expected_fields:
            missing = expected_fields - set(section)
            extra = set(section) - expected_fields
            raise DomainRawDataError(
                f"{section_name} alanları hatalı. Eksik: {missing}, Fazla: {extra}"
            )

        result[section_name] = dict(section)

    rdap = result["rdap"]
    _validate_optional_date(rdap["registration_date"], "registration_date")
    _validate_optional_date(rdap["expiration_date"], "expiration_date")
    _validate_optional_string(rdap["registrar"], "registrar")
    _validate_domain_age(rdap["domain_age_days"])

    dns = result["dns"]
    normalized_dns: dict[str, list[str]] = {}

    for record_type in sorted(EXPECTED_SECTIONS["dns"]):
        _validate_dns_records(dns[record_type], record_type)
        normalized_dns[record_type] = list(dns[record_type])

    # DS eski ham verilerde bulunmayabilir. Yoksa bilinmiyor kabul edilir.
    if "DS" in dns:
        _validate_dns_records(dns["DS"], "DS")
        normalized_dns["DS"] = list(dns["DS"])

    result["dns"] = normalized_dns

    tls = result["tls"]
    _validate_optional_string(tls["issuer"], "issuer")
    _validate_optional_date(tls["valid_from"], "valid_from")
    _validate_optional_date(tls["valid_to"], "valid_to")

    return deepcopy(result)


def _validate_update_target(raw_data: MutableMapping[str, Any]) -> None:
    """Güncelleme hedefinin geçerli ve değiştirilebilir olduğunu kontrol eder."""
    if not isinstance(raw_data, MutableMapping):
        raise DomainRawDataError(
            "Güncelleme hedefi değiştirilebilir mapping olmalıdır."
        )

    validate_domain_raw_data(raw_data)

    for section_name in EXPECTED_SECTIONS:
        if not isinstance(raw_data[section_name], MutableMapping):
            raise DomainRawDataError(
                f"{section_name} bölümü güncelleme için değiştirilebilir olmalıdır."
            )


def update_rdap_data(
    raw_data: MutableMapping[str, Any],
    *,
    registration_date: Any = _UNSET,
    expiration_date: Any = _UNSET,
    registrar: Any = _UNSET,
    domain_age_days: Any = _UNSET,
) -> None:
    """RDAP alanlarını doğrulayarak günceller."""
    _validate_update_target(raw_data)

    updates: dict[str, Any] = {
        "registration_date": registration_date,
        "expiration_date": expiration_date,
        "registrar": registrar,
        "domain_age_days": domain_age_days,
    }

    # Önce tüm yeni değerleri doğrula; hata varsa mevcut veriyi değiştirme.
    for field, value in updates.items():
        if value is _UNSET:
            continue

        if field in ("registration_date", "expiration_date"):
            _validate_optional_date(value, field)
        elif field == "registrar":
            _validate_optional_string(value, field)
        else:
            _validate_domain_age(value)

    raw_data["rdap"].update(
        {field: value for field, value in updates.items() if value is not _UNSET}
    )


def update_dns_data(
    raw_data: MutableMapping[str, Any],
    records: Mapping[str, list[str]],
) -> None:
    """DNS kayıtlarını doğrulayarak topluca günceller."""
    _validate_update_target(raw_data)

    if not isinstance(records, Mapping):
        raise DomainRawDataError("DNS güncellemesi bir mapping olmalıdır.")

    updates: dict[str, list[str]] = {}

    for record_type, values in records.items():
        if not isinstance(record_type, str):
            raise DomainRawDataError(
                "DNS kayıt türü anahtarı metin olmalıdır."
            )

        normalized_type = record_type.upper()

        if normalized_type not in EXPECTED_SECTIONS["dns"] | {"DS"}:
            raise DomainRawDataError(
                f"Bilinmeyen DNS kayıt türü: {record_type}"
            )

        if normalized_type in updates:
            raise DomainRawDataError(
                f"Yinelenen DNS kayıt türü: {normalized_type}"
            )

        _validate_dns_records(values, normalized_type)
        updates[normalized_type] = list(values)

    # Tüm kayıtlar doğrulandıktan sonra tek seferde güncelle.
    raw_data["dns"].update(updates)


def update_tls_data(
    raw_data: MutableMapping[str, Any],
    *,
    issuer: Any = _UNSET,
    valid_from: Any = _UNSET,
    valid_to: Any = _UNSET,
) -> None:
    """TLS alanlarını doğrulayarak günceller."""
    _validate_update_target(raw_data)

    updates = {
        "issuer": issuer,
        "valid_from": valid_from,
        "valid_to": valid_to,
    }

    # Önce tüm yeni değerleri doğrula; hata varsa mevcut veriyi değiştirme.
    for field, value in updates.items():
        if value is _UNSET:
            continue

        if field == "issuer":
            _validate_optional_string(value, field)
        else:
            _validate_optional_date(value, field)

    raw_data["tls"].update(
        {field: value for field, value in updates.items() if value is not _UNSET}
    )
