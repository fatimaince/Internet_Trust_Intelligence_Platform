"""Reputation modülü için özellik normalizasyonu."""

from math import isclose
from typing import Any


def _validate_count(value: int) -> int:
    """Sayım değerlerinin negatif olmayan tam sayı olmasını sağlar."""

    if type(value) is not int or value < 0:
        raise ValueError("Count must be a non-negative integer.")

    return value


def _normalize_count(count: int) -> float:
    """Negatif olmayan sayımları x / (x + 1) ile ölçekler."""

    count = _validate_count(count)

    return count / (count + 1)


def _calculate_ratio(
    count: int,
    total: int,
) -> float | None:
    """Toplam sıfır olduğunda tanımsız oranı None olarak korur."""

    if total == 0:
        return None

    return count / total


def _validate_ratio(
    value: float | None,
    expected: float | None,
) -> float | None:
    """Mevcut oranın sayım değerleriyle tutarlılığını doğrular."""

    if expected is None:
        if value is not None:
            raise ValueError("Ratio must be None when total is zero.")

        return None

    if (
        type(value) not in (int, float)
        or not 0.0 <= value <= 1.0
        or not isclose(value, expected, abs_tol=1e-9)
    ):
        raise ValueError("Invalid or inconsistent ratio.")

    return float(value)


def normalize_reputation_features(
    features: dict[str, Any],
) -> dict[str, float | None]:
    """
    Reputation özelliklerini analiz için normalize eder.

    Orijinal özellikleri değiştirmez.
    Risk skoru veya nihai güvenlik kararı üretmez.
    """

    # Kaynak ve karar sayılarını doğrula.
    provider_count = _validate_count(features["provider_count"])

    malicious_count = _validate_count(features["malicious_count"])
    suspicious_count = _validate_count(features["suspicious_count"])
    harmless_count = _validate_count(features["harmless_count"])
    unknown_count = _validate_count(features["unknown_count"])

    # Bilinen kararların toplamını hesapla.
    known_count = (
        malicious_count
        + suspicious_count
        + harmless_count
    )

    # Karar sayıları ile kaynak sayısının tutarlılığını kontrol et.
    if known_count + unknown_count != provider_count:
        raise ValueError(
            "Verdict counts must match provider count."
        )

    # Feature Engineering aşamasındaki oranları doğrula ve koru.
    malicious_ratio = _validate_ratio(
        features["malicious_ratio"],
        _calculate_ratio(malicious_count, known_count),
    )

    suspicious_ratio = _validate_ratio(
        features["suspicious_ratio"],
        _calculate_ratio(suspicious_count, known_count),
    )

    # Zararsız kararların bilinen kararlara oranı.
    harmless_ratio = _calculate_ratio(
        harmless_count,
        known_count,
    )

    # Bilinmeyen kararların tüm kaynaklara oranı.
    unknown_ratio = _calculate_ratio(
        unknown_count,
        provider_count,
    )

    # Gösterge sayılarını ölçekle.
    blacklist_normalized = _normalize_count(
        features["blacklist_match_count"]
    )

    phishing_normalized = _normalize_count(
        features["phishing_indicator_count"]
    )

    malware_normalized = _normalize_count(
        features["malware_indicator_count"]
    )

    # Karar çelişkisi bilgisini doğrula.
    conflict = features["has_verdict_conflict"]

    if not isinstance(conflict, bool):
        raise ValueError("Verdict conflict must be a boolean.")

    if conflict != (malicious_count > 0 and harmless_count > 0):
        raise ValueError("Inconsistent verdict conflict.")

    # Normalize edilmiş özellikleri döndür.
    return {
        "malicious_ratio": malicious_ratio,
        "suspicious_ratio": suspicious_ratio,
        "harmless_ratio": harmless_ratio,
        "unknown_ratio": unknown_ratio,
        "blacklist_normalized": blacklist_normalized,
        "phishing_normalized": phishing_normalized,
        "malware_normalized": malware_normalized,
        "verdict_conflict": float(conflict),
    }