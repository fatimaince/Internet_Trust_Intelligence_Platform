
"""Domain verilerinden analiz özellikleri üretir."""

import math
from datetime import datetime, timezone
from typing import Any

from modules.domain.targets import DomainTarget


FEATURE_VERSION = "3"

DNS_RECORD_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "DS")

FEATURE_COLUMNS = (
    "domain_age_days",
    "days_until_expiration",
    "is_expired",
    "rdap_available",
    "dns_available",
    "tls_available",
    "ct_available",
    "ssl_days_remaining",
    "ssl_is_expired",
    "ssl_not_yet_valid",
    "ssl_validity_days",
    "ssl_days_since_activation",
    "dns_record_count",
    "dns_a_record_count",
    "dns_aaaa_record_count",
    "dns_ns_record_count",
    "dns_mx_record_count",
    "dns_txt_record_count",
    "dns_ds_record_count",
    "has_mx_record",
    "has_ns_record",
    "has_spf",
    "dnssec_enabled",
    "domain_length",
    "domain_label_count",
    "subdomain_depth",
    "registered_domain_length",
    "registered_domain_entropy",
    "is_idn",
    "ct_certificate_count",
    "ct_unique_issuer_count",
    "ct_latest_certificate_age_days",
    "ct_oldest_certificate_age_days",
    "ct_recent_30_days_count",
    "ct_recent_90_days_count",
    "ct_wildcard_name_count",
    "ct_unique_name_count",
)


def _parse_date(
    value: Any,
    issues: list[str],
    field_name: str,
    assume_utc: bool = False,
) -> datetime | None:
    """Tarih değerini UTC formatına dönüştürür."""

    if value is None:
        return None

    if not isinstance(value, str):
        issues.append(f"{field_name}: Tarih metin biçiminde olmalıdır.")
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        issues.append(f"{field_name}: Geçersiz tarih formatı.")
        return None

    if parsed.utcoffset() is None:
        if not assume_utc:
            issues.append(f"{field_name}: Saat dilimi bilgisi eksik.")
            return None

        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def _source_available(
    collection_result: dict[str, Any],
    source_name: str,
) -> bool:
    """Collector çıktısındaki başarılı kaynakları kontrol eder."""

    envelope = collection_result.get("envelope")

    if not isinstance(envelope, dict):
        return False

    sources = envelope.get("sources")

    return isinstance(sources, list) and source_name in sources


def _calculate_entropy(value: str) -> float | None:
    """Shannon entropisini hesaplar."""

    if not value:
        return None

    probabilities = [
        value.count(character) / len(value)
        for character in set(value)
    ]

    return -sum(
        probability * math.log2(probability)
        for probability in probabilities
    )


def _get_domain_age_category(age_days: int | None) -> str | None:
    """Domain yaşını kategorilere ayırır."""

    if age_days is None:
        return None

    if age_days < 365:
        return "new"

    if age_days < 1095:
        return "medium"

    return "old"


def _get_dns_features(
    dns_data: dict[str, Any],
    dns_available: bool,
    issues: list[str],
) -> dict[str, Any]:
    """DNS kayıtlarından sayısal ve mantıksal özellikler üretir."""

    feature_names = {
        "A": "dns_a_record_count",
        "AAAA": "dns_aaaa_record_count",
        "NS": "dns_ns_record_count",
        "MX": "dns_mx_record_count",
        "TXT": "dns_txt_record_count",
        "DS": "dns_ds_record_count",
    }

    unavailable = {
        "dns_record_count": None,
        **{name: None for name in feature_names.values()},
        "has_mx_record": None,
        "has_ns_record": None,
        "has_spf": None,
        "dnssec_enabled": None,
    }

    if not dns_available:
        return unavailable

    records: dict[str, list[str]] = {}

    # DS yeni bir alan olduğundan eski DNS verileriyle de uyumlu olmalı.
    for record_type in ("A", "AAAA", "NS", "MX", "TXT"):
        values = dns_data.get(record_type)

        if not isinstance(values, list) or not all(
            isinstance(value, str) for value in values
        ):
            issues.append(
                f"DNS: {record_type} kayıt verisi geçersiz."
            )
            return unavailable

        records[record_type] = values

    ds_values = dns_data.get("DS")
    if ds_values is not None and (
        not isinstance(ds_values, list)
        or not all(isinstance(value, str) for value in ds_values)
    ):
        issues.append("DNS: DS kayıt verisi geçersiz.")
        return unavailable

    records["DS"] = ds_values if isinstance(ds_values, list) else []

    counts = {
        feature_names[record_type]: len(records[record_type])
        for record_type in feature_names
    }

    has_spf = (
        True
        if any(
            "v=spf1" in record.lower()
            for record in records["TXT"]
        )
        else None
    )

    return {
        "dns_record_count": sum(
            len(records[record_type])
            for record_type in ("A", "AAAA", "NS", "MX", "TXT")
        ),
        **counts,
        "has_mx_record": True if records["MX"] else None,
        "has_ns_record": True if records["NS"] else None,
        "has_spf": has_spf,
        "dnssec_enabled": (
            bool(records["DS"]) if ds_values is not None else None
        ),
    }


def _get_lexical_features(
    target: DomainTarget,
) -> dict[str, Any]:
    """Domain adının yapısal özelliklerini hesaplar."""

    hostname = target.hostname
    registered_domain = target.registered_domain
    labels = hostname.split(".")

    return {
        "domain_length": len(hostname),
        "domain_label_count": len(labels),
        "subdomain_depth": (
            len(labels) - len(registered_domain.split("."))
            if registered_domain
            else None
        ),
        "registered_domain_length": (
            len(registered_domain)
            if registered_domain
            else None
        ),
        "registered_domain_entropy": (
            _calculate_entropy(registered_domain.split(".")[0])
            if registered_domain
            else None
        ),
        "is_idn": target.is_idn,
    }


def _normalize_fingerprint_value(value: Any) -> str:
    """CT tekrar kontrolü için alan değerini normalize eder."""

    if isinstance(value, str):
        return " ".join(value.strip().lower().split())

    return str(value) if value is not None else ""


def _certificate_key(certificate: dict[str, Any]) -> tuple | None:
    """CT sertifikası için tekrar kontrol anahtarı oluşturur."""

    certificate_id = certificate.get("id")

    if certificate_id is not None:
        return ("id", str(certificate_id))

    fields = (
        "common_name",
        "name_value",
        "issuer",
        "not_before",
        "not_after",
    )

    fingerprint = tuple(
        _normalize_fingerprint_value(certificate.get(field))
        for field in fields
    )

    if not any(fingerprint):
        return None

    return ("content", *fingerprint)


def _get_ct_features(
    collection_result: dict[str, Any],
    reference_time: datetime,
    issues: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Certificate Transparency verilerinden özellikler üretir."""

    feature_names = (
        "ct_certificate_count",
        "ct_unique_issuer_count",
        "ct_latest_certificate_age_days",
        "ct_oldest_certificate_age_days",
        "ct_recent_30_days_count",
        "ct_recent_90_days_count",
        "ct_wildcard_name_count",
        "ct_unique_name_count",
    )

    unavailable = {name: None for name in feature_names}

    if not _source_available(
        collection_result,
        "certificate_transparency",
    ):
        return unavailable, []

    ct_data = collection_result.get("certificate_transparency")

    if not isinstance(ct_data, dict):
        issues.append("CT: Sertifika verisi geçersiz.")
        return unavailable, []

    certificates = ct_data.get("certificates")

    if not isinstance(certificates, list):
        issues.append("CT: Sertifika listesi bulunamadı.")
        return unavailable, []

    unique_certificates = []
    seen_keys = set()

    for certificate in certificates:
        if not isinstance(certificate, dict):
            issues.append("CT: Geçersiz sertifika kaydı atlandı.")
            continue

        key = _certificate_key(certificate)

        if key is None:
            issues.append(
                "CT: Kimlik bilgisi olmayan sertifika kaydı atlandı."
            )
            continue

        if key in seen_keys:
            continue

        seen_keys.add(key)
        unique_certificates.append(certificate)

    issuers = set()
    names = set()
    certificate_ages = []

    recent_30_days_count = 0
    recent_90_days_count = 0
    invalid_date_count = 0
    future_date_count = 0

    for certificate in unique_certificates:
        issuer = certificate.get("issuer")

        if isinstance(issuer, str) and issuer.strip():
            issuers.add(issuer.strip().lower())

        common_name = certificate.get("common_name")

        if isinstance(common_name, str) and common_name.strip():
            names.add(common_name.strip().lower())

        name_value = certificate.get("name_value")

        if isinstance(name_value, str):
            names.update(
                name.strip().lower()
                for name in name_value.splitlines()
                if name.strip()
            )

        # CT sağlayıcısının saat dilimsiz tarihleri UTC kabul edilir.
        not_before = _parse_date(
            certificate.get("not_before"),
            issues,
            "CT not_before",
            assume_utc=True,
        )

        if not_before is None:
            invalid_date_count += 1
            continue

        age_days = (
            reference_time - not_before
        ).total_seconds() / 86400

        if age_days < 0:
            future_date_count += 1
            continue

        certificate_ages.append(age_days)

        if age_days <= 30:
            recent_30_days_count += 1

        if age_days <= 90:
            recent_90_days_count += 1

    if invalid_date_count:
        issues.append(
            f"CT: {invalid_date_count} sertifikanın başlangıç "
            "tarihi hesaplamada kullanılamadı."
        )

    if future_date_count:
        issues.append(
            f"CT: {future_date_count} sertifikanın başlangıç "
            "tarihi referans zamanından ileride."
        )

    wildcard_names = {
        name for name in names if name.startswith("*.")
    }

    dates_complete = (
        len(certificate_ages) == len(unique_certificates)
    )

    features = {
        "ct_certificate_count": len(unique_certificates),
        "ct_unique_issuer_count": len(issuers),
        "ct_latest_certificate_age_days": (
            math.floor(min(certificate_ages))
            if certificate_ages
            else None
        ),
        "ct_oldest_certificate_age_days": (
            math.floor(max(certificate_ages))
            if certificate_ages
            else None
        ),
        "ct_recent_30_days_count": (
            recent_30_days_count if dates_complete else None
        ),
        "ct_recent_90_days_count": (
            recent_90_days_count if dates_complete else None
        ),
        "ct_wildcard_name_count": len(wildcard_names),
        "ct_unique_name_count": len(names),
    }

    return features, unique_certificates


def engineer_domain_features(
    cleaned_data: dict[str, Any],
    target: DomainTarget,
    collection_result: dict[str, Any],
    reference_time: datetime | None = None,
) -> dict[str, Any]:
    """Temizlenmiş domain verilerinden analiz özellikleri üretir."""

    if not isinstance(cleaned_data, dict):
        raise TypeError("cleaned_data bir sözlük olmalıdır.")

    # Aynı sınıf farklı modül kimliğiyle yüklenmiş olabilir.
    # Bu nedenle DomainTarget yapısını da doğrula.
    valid_target = (
        isinstance(target, DomainTarget)
        or (
            type(getattr(target, "original", None)) is str
            and type(getattr(target, "hostname", None)) is str
            and type(getattr(target, "unicode_hostname", None)) is str
            and type(getattr(target, "tld", None)) is str
            and (
                getattr(target, "registered_domain", None) is None
                or type(getattr(target, "registered_domain", None)) is str
            )
            and type(getattr(target, "is_idn", None)) is bool
        )
    )

    if not valid_target:
        raise TypeError("target bir DomainTarget nesnesi olmalıdır.")

    if not isinstance(collection_result, dict):
        raise TypeError("collection_result bir sözlük olmalıdır.")

    if reference_time is None:
        reference_time = datetime.now(timezone.utc)

    if (
        not isinstance(reference_time, datetime)
        or reference_time.utcoffset() is None
    ):
        raise ValueError(
            "reference_time saat dilimi içeren bir tarih olmalıdır."
        )

    now = reference_time.astimezone(timezone.utc)
    issues: list[str] = []

    rdap = cleaned_data.get("rdap", {})
    dns = cleaned_data.get("dns", {})
    tls = cleaned_data.get("tls", {})

    if not all(
        isinstance(section, dict)
        for section in (rdap, dns, tls)
    ):
        raise ValueError(
            "RDAP, DNS ve TLS verileri sözlük olmalıdır."
        )

    rdap_available = _source_available(collection_result, "rdap")
    dns_available = _source_available(collection_result, "dns")
    tls_available = _source_available(collection_result, "tls")

    # RDAP özellikleri
    registration_date = (
        _parse_date(
            rdap.get("registration_date"),
            issues,
            "RDAP registration_date",
        )
        if rdap_available
        else None
    )

    expiration_date = (
        _parse_date(
            rdap.get("expiration_date"),
            issues,
            "RDAP expiration_date",
        )
        if rdap_available
        else None
    )

    domain_age_days = None

    if registration_date is not None:
        age = (now - registration_date).total_seconds() / 86400

        if age >= 0:
            domain_age_days = math.floor(age)
        else:
            issues.append(
                "RDAP: Kayıt tarihi referans zamanından ileride."
            )

    days_until_expiration = (
        math.ceil(
            (expiration_date - now).total_seconds() / 86400
        )
        if expiration_date is not None
        else None
    )

    is_expired = (
        expiration_date <= now
        if expiration_date is not None
        else None
    )

    # TLS özellikleri
    valid_from = (
        _parse_date(
            tls.get("valid_from"),
            issues,
            "TLS valid_from",
        )
        if tls_available
        else None
    )

    valid_to = (
        _parse_date(
            tls.get("valid_to"),
            issues,
            "TLS valid_to",
        )
        if tls_available
        else None
    )

    ssl_interval_valid = True

    if (
        valid_from is not None
        and valid_to is not None
        and valid_to < valid_from
    ):
        ssl_interval_valid = False
        issues.append(
            "TLS: Sertifika bitiş tarihi başlangıç tarihinden önce."
        )

    if not ssl_interval_valid:
        ssl_days_remaining = None
        ssl_is_expired = None
        ssl_not_yet_valid = None
        ssl_validity_days = None
        ssl_days_since_activation = None
    else:
        ssl_days_remaining = (
            math.ceil((valid_to - now).total_seconds() / 86400)
            if valid_to is not None
            else None
        )

        ssl_is_expired = (
            valid_to <= now if valid_to is not None else None
        )

        ssl_not_yet_valid = (
            valid_from > now if valid_from is not None else None
        )

        ssl_validity_days = (
            math.ceil(
                (valid_to - valid_from).total_seconds() / 86400
            )
            if valid_from is not None and valid_to is not None
            else None
        )

        ssl_days_since_activation = (
            math.floor((now - valid_from).total_seconds() / 86400)
            if valid_from is not None and valid_from <= now
            else None
        )

    # DNS, domain yapısı ve CT özellikleri
    dns_features = _get_dns_features(
        dns,
        dns_available,
        issues,
    )

    lexical_features = _get_lexical_features(target)

    ct_features, ct_certificates = _get_ct_features(
        collection_result,
        now,
        issues,
    )

    ct_data = collection_result.get("certificate_transparency")

    ct_available = (
        _source_available(
            collection_result,
            "certificate_transparency",
        )
        and isinstance(ct_data, dict)
        and isinstance(ct_data.get("certificates"), list)
    )

    features = {
        "domain_age_days": domain_age_days,
        "days_until_expiration": days_until_expiration,
        "is_expired": is_expired,
        "rdap_available": rdap_available,
        "dns_available": dns_available,
        "tls_available": tls_available,
        "ct_available": ct_available,
        "ssl_days_remaining": ssl_days_remaining,
        "ssl_is_expired": ssl_is_expired,
        "ssl_not_yet_valid": ssl_not_yet_valid,
        "ssl_validity_days": ssl_validity_days,
        "ssl_days_since_activation": ssl_days_since_activation,
        **dns_features,
        **lexical_features,
        **ct_features,
    }

    if set(features) != set(FEATURE_COLUMNS):
        raise RuntimeError(
            "Üretilen özellikler FEATURE_COLUMNS ile eşleşmiyor."
        )

    evidence = {
        "registrar_name": (
            rdap.get("registrar") if rdap_available else None
        ),
        "domain_age_category": _get_domain_age_category(
            domain_age_days
        ),
        "ssl_issuer": (
            tls.get("issuer") if tls_available else None
        ),
        "ssl_valid_from": (
            valid_from.isoformat() if valid_from else None
        ),
        "ssl_valid_to": (
            valid_to.isoformat() if valid_to else None
        ),
        "ct_certificates": ct_certificates,
    }

    return {
        "feature_version": FEATURE_VERSION,
        "features": features,
        "evidence": evidence,
        "data_quality_issues": list(dict.fromkeys(issues)),
    }
