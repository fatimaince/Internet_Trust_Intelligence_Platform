
"""Domain kaynaklarından gelen ham verileri kanıt için düzenler."""

from collections.abc import Mapping
from typing import Any

from modules.domain.evidence.sources import (
    CERTIFICATE_TRANSPARENCY,
    DNS,
    RDAP,
    TLS,
)

MAX_DNS_RECORDS_PER_TYPE = 50
MAX_CT_CERTIFICATES_PER_FINDING = 10


def limit_list(
    values: Any,
    limit: int,
) -> tuple[list[Any], int]:
    """Listeyi sınırlar ve atlanan öğe sayısını döndürür."""

    if not isinstance(values, list):
        return [], 0

    return values[:limit], max(0, len(values) - limit)


def build_dns_raw(
    dns_data: Mapping[str, Any],
) -> dict[str, Any]:
    """DNS kayıtlarını sınırlı ve düzenli kanıt verisine dönüştürür."""

    raw: dict[str, Any] = {}
    omitted: dict[str, int] = {}

    for record_type in ("A", "AAAA", "NS", "MX", "TXT", "DS"):
        records = dns_data.get(record_type)

        if not isinstance(records, list):
            continue

        selected, omitted_count = limit_list(
            records,
            MAX_DNS_RECORDS_PER_TYPE,
        )

        raw[record_type] = selected

        if omitted_count:
            omitted[record_type] = omitted_count

    if omitted:
        raw["_omitted_records"] = omitted

    return raw


def build_ct_raw(
    collection_result: Mapping[str, Any],
) -> dict[str, Any] | None:
    """CT collector çıktısından sınırlı sertifika kanıtı oluşturur."""

    ct_data = collection_result.get("certificate_transparency")

    if not isinstance(ct_data, Mapping):
        return None

    certificates = ct_data.get("certificates")

    if not isinstance(certificates, list):
        return None

    selected, omitted_count = limit_list(
        certificates,
        MAX_CT_CERTIFICATES_PER_FINDING,
    )

    normalized_certificates = []

    allowed_fields = (
        "id",
        "common_name",
        "name_value",
        "issuer",
        "not_before",
        "not_after",
    )

    for certificate in selected:
        if not isinstance(certificate, Mapping):
            continue

        normalized_certificates.append({
            field: certificate.get(field)
            for field in allowed_fields
            if field in certificate
        })

    raw: dict[str, Any] = {
        "certificates": normalized_certificates,
    }

    if omitted_count:
        raw["omitted_certificate_count"] = omitted_count

    return raw


def build_source_raw(
    source_code: str,
    envelope: Mapping[str, Any],
    collection_result: Mapping[str, Any],
) -> dict[str, Any] | None:
    """İlgili kaynağın kanıt verisini oluşturur."""

    raw_data = envelope.get("raw_data")

    if not isinstance(raw_data, Mapping):
        return None

    if source_code == RDAP:
        section = raw_data.get("rdap")

        if not isinstance(section, Mapping):
            return None

        fields = (
            "registration_date",
            "expiration_date",
            "registrar",
            "domain_age_days",
        )

        return {
            field: section.get(field)
            for field in fields
            if field in section
        }

    if source_code == DNS:
        section = raw_data.get("dns")

        if not isinstance(section, Mapping):
            return None

        return build_dns_raw(section)

    if source_code == TLS:
        section = raw_data.get("tls")

        if not isinstance(section, Mapping):
            return None

        fields = (
            "issuer",
            "valid_from",
            "valid_to",
        )

        return {
            field: section.get(field)
            for field in fields
            if field in section
        }

    if source_code == CERTIFICATE_TRANSPARENCY:
        return build_ct_raw(collection_result)

    return None
