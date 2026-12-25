"""Behavior ham verilerini temizleme ve standartlaştırma işlemleri."""

from typing import Any

from .raw_data import BehaviorRawData


def _clean_text(value: str | None) -> str | None:
    """Metnin başındaki ve sonundaki boşlukları temizler."""

    if value is None:
        return None

    cleaned = value.strip()

    return cleaned or None


def clean_behavior_raw_data(
    raw_data: dict[str, Any]
) -> dict[str, Any]:
    """Behavior ham verisini doğrular ve temizlenmiş bir kopya döndürür."""

    # Önce Pydantic ile verinin doğru yapıda olduğunu kontrol et.
    cleaned = BehaviorRawData.model_validate(
        raw_data
    ).model_dump(by_alias=True)

    # Content-Type ve sayfa başlığındaki gereksiz boşlukları temizle.
    for field in ("content_type", "page_title"):
        cleaned[field] = _clean_text(cleaned[field])

    # HSTS ve CSP başlıklarını temizle.
    for field in ("hsts", "csp"):
        cleaned["security_headers"][field] = _clean_text(
            cleaned["security_headers"][field]
        )

    # Yönlendirme adreslerinin başındaki ve sonundaki
    # boşlukları temizle. URL'nin geri kalanını değiştirme.
    for redirect in cleaned["redirect_chain"]:
        redirect["from"] = redirect["from"].strip()
        redirect["to"] = redirect["to"].strip()

    return cleaned