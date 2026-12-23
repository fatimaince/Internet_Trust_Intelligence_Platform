"""Domain verilerini kullanarak analiz özellikleri hesaplama işlemleri."""

import math
from datetime import datetime, timezone
from typing import Any


def _parse_date(value: str | None) -> datetime | None:
    """Tarih bilgisini hesaplama yapabilmek için UTC formatına çevirir."""
    if value is None:
        return None

    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if parsed.utcoffset() is None:
        raise ValueError("Tarih bilgisi saat dilimi içermelidir.")

    return parsed.astimezone(timezone.utc)


def engineer_domain_features(
    cleaned_data: dict[str, Any],
    reference_time: datetime | None = None,
) -> dict[str, Any]:
    """Temizlenmiş domain verilerinden analizde kullanacağımız özellikleri hesaplar."""
    # Testlerde aynı sonuçları alabilmek için sabit bir zaman verilebilir.
    if reference_time is None:
        reference_time = datetime.now(timezone.utc)
    elif reference_time.utcoffset() is None:
        raise ValueError("reference_time saat dilimi içermelidir.")

    now = reference_time.astimezone(timezone.utc)

    rdap = cleaned_data["rdap"]
    dns = cleaned_data["dns"]
    tls = cleaned_data["tls"]

    # Tarih bilgilerini hesaplamalarda kullanmak için dönüştürüyoruz.
    registration_date = _parse_date(rdap["registration_date"])
    expiration_date = _parse_date(rdap["expiration_date"])
    certificate_expiration = _parse_date(tls["valid_to"])

    # Domain yaşı hazır değilse kayıt tarihinden hesaplıyoruz.
    domain_age = rdap["domain_age_days"]
    if domain_age is None and registration_date is not None:
        domain_age = max((now - registration_date).days, 0)

    # Domain yaşına göre kategori belirliyoruz.
    if domain_age is None:
        domain_age_category = None
    elif domain_age < 365:
        domain_age_category = "new"
    elif domain_age < 1095:
        domain_age_category = "medium"
    else:
        domain_age_category = "old"

    # Domain'in bitiş tarihine kaç gün kaldığını buluyoruz.
    days_until_expiration = (
        math.ceil((expiration_date - now).total_seconds() / 86400)
        if expiration_date is not None
        else None
    )

    # SSL sertifikasının bitiş tarihine kalan süreyi hesaplıyoruz.
    ssl_days_remaining = (
        math.ceil((certificate_expiration - now).total_seconds() / 86400)
        if certificate_expiration is not None
        else None
    )

    # DNS kayıtlarının toplam sayısını buluyoruz.
    dns_record_count = sum(len(records) for records in dns.values())

    # Her DNS kayıt türünün sayısını ayrı ayrı hesaplıyoruz.
    dns_a_record_count = len(dns["A"])
    dns_aaaa_record_count = len(dns["AAAA"])
    dns_ns_record_count = len(dns["NS"])
    dns_mx_record_count = len(dns["MX"])
    dns_txt_record_count = len(dns["TXT"])

    # Hesapladığımız özellikleri tek bir sözlükte topluyoruz.
    return {
        "domain_age_days": domain_age,
        "domain_age_category": domain_age_category,
        "days_until_expiration": days_until_expiration,
        "is_expired": (
            expiration_date <= now if expiration_date is not None else None
        ),
        "ssl_days_remaining": ssl_days_remaining,
        "ssl_is_expired": (
            certificate_expiration <= now
            if certificate_expiration is not None
            else None
        ),
        "dns_record_count": dns_record_count,
        "dns_a_record_count": dns_a_record_count,
        "dns_aaaa_record_count": dns_aaaa_record_count,
        "dns_ns_record_count": dns_ns_record_count,
        "dns_mx_record_count": dns_mx_record_count,
        "dns_txt_record_count": dns_txt_record_count,
        "has_mx_record": bool(dns["MX"]),
        "has_ns_record": bool(dns["NS"]),
    }
