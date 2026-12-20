"""Domain ham verilerini temizleme ve standartlaştırma yardımcıları."""

from typing import Any

from .raw_data import validate_domain_raw_data


def clean_domain_raw_data(raw_data: dict[str, Any]) -> dict[str, Any]:
    """Domain ham verisini doğrular, temizler ve yeni bir sözlük döndürür.

    - RDAP ve TLS metin alanlarındaki baştaki/sondaki boşlukları temizler.
    - Boş metin alanlarını None olarak düzenler.
    - DNS kayıtlarındaki boş değerleri kaldırır.
    - DNS kayıtlarını tekrarlardan arındırır ve sıralar.
    - TXT kayıtlarının içerik boşluklarını korur.
    - Girdi verisini değiştirmez.
    - Tarih ve domain yaşı değerlerini değiştirmez.
    """
    cleaned = validate_domain_raw_data(raw_data)

    # RDAP ve TLS metin alanlarını temizle.
    text_fields = (
        ("rdap", "registrar"),
        ("tls", "issuer"),
    )

    for section, field in text_fields:
        value = cleaned[section][field]

        if value is not None:
            normalized = value.strip()
            cleaned[section][field] = normalized or None

    # DNS kayıtlarını temizle, tekrarları kaldır ve sırala.
    for record_type, records in cleaned["dns"].items():
        if record_type == "TXT":
            normalized_records = [
                record for record in records if record.strip()
            ]
        else:
            normalized_records = [
                record.strip() for record in records if record.strip()
            ]

        cleaned["dns"][record_type] = sorted(set(normalized_records))

    return cleaned
