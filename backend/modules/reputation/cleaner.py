"""Reputation ham verilerini temizleme ve standartlaştırma işlemleri."""

from typing import Any

from .raw_data import ReputationRawData


def _clean_text(
    value: str | None,
    *,
    lowercase: bool = False
) -> str | None:
    """Metinlerin başındaki ve sonundaki boşlukları temizler."""

    if value is None:
        return None

    value = value.strip()

    if lowercase:
        value = value.lower()

    return value or None


def _clean_list(
    values: list[str],
    *,
    lowercase: bool = False
) -> list[str]:
    """Boş ve tekrarlanan kayıtları ilk görülme sırasını koruyarak kaldırır."""

    result = []
    seen = set()

    for value in values:
        cleaned = _clean_text(value, lowercase=lowercase)

        if cleaned is None or cleaned in seen:
            continue

        seen.add(cleaned)
        result.append(cleaned)

    return result


def clean_reputation_raw_data(
    raw_data: dict[str, Any]
) -> dict[str, Any]:
    """Reputation verilerini doğrular ve temizlenmiş bir kopya döndürür."""

    # Ham veriyi Pydantic modeli ile doğrula.
    cleaned = ReputationRawData.model_validate(raw_data).model_dump()

    # Kaynak bilgilerini temizle.
    for item in cleaned["indicators"]:

        item["provider"] = _clean_text(
            item["provider"],
            lowercase=True
        )

        item["threat_type"] = _clean_text(
            item["threat_type"],
            lowercase=True
        )

        item["reference"] = _clean_text(
            item["reference"]
        )

    # Kara liste kayıtlarını temizle.
    cleaned["blacklist_matches"] = _clean_list(
        cleaned["blacklist_matches"],
        lowercase=True
    )

    # Phishing ve malware kayıtlarını temizle.
    for field in ("phishing_indicators", "malware_indicators"):
        cleaned[field] = _clean_list(cleaned[field])

    return cleaned