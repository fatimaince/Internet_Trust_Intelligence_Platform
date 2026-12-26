
"""Domain evidence kayıtları için açıklama oluşturma."""

from collections.abc import Mapping
from typing import Any

from modules.domain.evidence.sources import (
    CERTIFICATE_TRANSPARENCY,
    DNS,
    RDAP,
    TLS,
)

MAX_DESCRIPTION_LENGTH = 2000


def create_description(
    finding: Mapping[str, Any],
    source_code: str,
    target: str,
    raw: Mapping[str, Any],
) -> str:
    """Kanıt için açıklama oluşturur."""

    finding_code = finding["code"]

    title = finding.get("title")

    if isinstance(title, str) and title.strip():
        finding_title = title.strip()
    else:
        finding_title = finding_code

    source_names = {
        RDAP: "RDAP",
        DNS: "DNS",
        TLS: "TLS",
        CERTIFICATE_TRANSPARENCY: "Certificate Transparency",
    }

    source_name = source_names[source_code]

    if source_code == RDAP:
        details = []

        for field in (
            "registration_date",
            "expiration_date",
            "registrar",
            "domain_age_days",
        ):
            if raw.get(field) is not None:
                details.append(f"{field}: {raw[field]}")

        detail_text = (
            "; ".join(details)
            if details
            else "İlgili kayıt alanlarında değer bulunamadı."
        )

    elif source_code == DNS:
        details = []

        for record_type in ("A", "AAAA", "NS", "MX", "TXT"):
            if record_type in raw:
                details.append(
                    f"{record_type}: {len(raw[record_type])} kayıt"
                )

        detail_text = (
            "; ".join(details)
            if details
            else "İlgili DNS kayıtları bulunamadı."
        )

    elif source_code == TLS:
        details = [
            f"{field}: {raw[field]}"
            for field in ("issuer", "valid_from", "valid_to")
            if raw.get(field) is not None
        ]

        detail_text = (
            "; ".join(details)
            if details
            else "TLS sertifika alanlarında değer bulunamadı."
        )

    else:
        certificates = raw.get("certificates", [])

        detail_text = (
            f"{len(certificates)} sertifika kaydı kanıt kapsamına alındı."
        )

        omitted = raw.get("omitted_certificate_count", 0)

        if omitted:
            detail_text += (
                f" Ayrıca {omitted} kayıt boyut sınırı nedeniyle "
                "bu kanıt kaydına eklenmedi."
            )

    description = (
        f"{finding_title}: {target} için {source_name} "
        f"kaynağından alınan destekleyici veri. {detail_text}"
    )

    return description[:MAX_DESCRIPTION_LENGTH]
