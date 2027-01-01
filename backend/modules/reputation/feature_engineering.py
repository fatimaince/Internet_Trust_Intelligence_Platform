"""Reputation modülü için özellik çıkarma işlemleri."""

from collections import Counter
from collections.abc import Mapping
from typing import Any

from .cleaner import clean_reputation_raw_data


def _calculate_ratio(
    count: int,
    total: int,
) -> float | None:
    """Bilinen kararlar üzerinden oran hesaplar."""

    if total == 0:
        return None

    return count / total


def extract_reputation_features(
    cleaned_data: dict[str, Any],
) -> dict[str, Any]:
    """
    Reputation verilerinden analiz edilebilir özellikler üretir.

    Orijinal veriyi değiştirmez.
    Risk skoru veya nihai güvenlik kararı üretmez.
    """

    # Veriyi doğrula ve standartlaştırılmış bir kopya oluştur.
    data = clean_reputation_raw_data(cleaned_data)

    return extract_features_from_cleaned(data)


def extract_features_from_cleaned(
    data: dict[str, Any],
) -> dict[str, Any]:
    """
    Önceden doğrulanmış ve temizlenmiş verilerden
    Reputation özelliklerini üretir.

    Temizleme işlemini tekrar gerçekleştirmez.
    """

    indicators = data["indicators"]

    # Her veri kaynağının kararını bir kez değerlendir.
    provider_verdicts = {}

    for indicator in indicators:
        provider = indicator["provider"]
        verdict = indicator["verdict"]

        if provider is None:
            continue

        if verdict is None:
            verdict = "unknown"

        if provider in provider_verdicts:
            if provider_verdicts[provider] != verdict:
                raise ValueError(
                    f"Conflicting verdicts for provider: {provider}"
                )

            continue

        provider_verdicts[provider] = verdict

    return summarize_verdicts(provider_verdicts, data)


def summarize_verdicts(
    provider_verdicts: Mapping[str, str],
    data: Mapping[str, Any],
) -> dict[str, Any]:
    """Normalize edilmiş kararları ve gösterge listelerini özetler."""

    # Kararların dağılımını hesapla.
    verdict_counts = Counter(provider_verdicts.values())

    provider_count = len(provider_verdicts)

    malicious_count = verdict_counts["malicious"]
    suspicious_count = verdict_counts["suspicious"]
    harmless_count = verdict_counts["harmless"]
    unknown_count = verdict_counts["unknown"]

    # Unknown kararları oran hesabına dahil etme.
    known_count = (
        malicious_count
        + suspicious_count
        + harmless_count
    )

    malicious_ratio = _calculate_ratio(
        malicious_count,
        known_count,
    )

    suspicious_ratio = _calculate_ratio(
        suspicious_count,
        known_count,
    )

    # Farklı kaynaklar arasındaki karar çelişkisini belirle.
    has_verdict_conflict = (
        malicious_count > 0
        and harmless_count > 0
    )

    # Analiz aşamasında kullanılacak özellikleri döndür.
    return {
        "provider_count": provider_count,
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "harmless_count": harmless_count,
        "unknown_count": unknown_count,
        "malicious_ratio": malicious_ratio,
        "suspicious_ratio": suspicious_ratio,
        "blacklist_match_count": len(
            data["blacklist_matches"]
        ),
        "phishing_indicator_count": len(
            data["phishing_indicators"]
        ),
        "malware_indicator_count": len(
            data["malware_indicators"]
        ),
        "has_verdict_conflict": has_verdict_conflict,
    }