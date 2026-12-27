"""Reputation modülü için risk tespit kuralları."""

from __future__ import annotations

from typing import Any, get_args

from common.envelope import CollectionStatus

from .config import (
    MULTIPLE_MALICIOUS_THRESHOLD,
    RULE_SEVERITIES,
)
from .findings import FindingCategory, ReputationFinding


def _get_providers(
    cleaned_data: dict[str, Any],
    verdict: str,
) -> list[str]:
    """Belirtilen kararı veren benzersiz kaynakları döndürür."""

    providers = {
        item["provider"]
        for item in cleaned_data["indicators"]
        if item.get("provider")
        and item.get("verdict") == verdict
    }

    return sorted(providers)


def _create_finding(
    *,
    code: str,
    title: str,
    category: FindingCategory,
    rationale: str,
    entity: str,
    providers: list[str] | None = None,
    basis: dict[str, Any] | None = None,
) -> ReputationFinding:
    """Ortak yapılandırmaya uygun bir risk bulgusu oluşturur."""

    return ReputationFinding(
        code=code,
        title=title,
        category=category,
        severity=RULE_SEVERITIES[code],
        rationale=rationale,
        entity=entity,
        providers=providers or [],
        basis=basis or {},
        is_anomaly=False,
    )


def evaluate_reputation_rules(
    *,
    entity: str,
    collection_status: CollectionStatus,
    cleaned_data: dict[str, Any],
    features: dict[str, Any],
) -> list[ReputationFinding]:
    """
    Reputation risk kurallarını değerlendirir.

    Risk puanı hesaplamaz.
    Orijinal verileri değiştirmez.
    Tespit edilen bulguları liste halinde döndürür.
    """

    if collection_status not in get_args(CollectionStatus):
        raise ValueError("Invalid collection status.")

    findings: list[ReputationFinding] = []

    # Veri toplama tamamen başarısız olmuşsa risk kararı üretme.
    if collection_status == "failed":
        findings.append(
            _create_finding(
                code="REP_INSUFFICIENT_DATA",
                title="Insufficient reputation data",
                category="data_quality",
                rationale=(
                    "Reputation data collection failed."
                ),
                entity=entity,
                basis={
                    "collection_status": collection_status,
                },
            )
        )

        return findings

    # Karar türlerine göre veri kaynaklarını belirle.
    malicious_providers = _get_providers(
        cleaned_data,
        "malicious",
    )

    suspicious_providers = _get_providers(
        cleaned_data,
        "suspicious",
    )

    harmless_providers = _get_providers(
        cleaned_data,
        "harmless",
    )

    malicious_count = features["malicious_count"]
    suspicious_count = features["suspicious_count"]
    harmless_count = features["harmless_count"]

    # Feature değerleri ile kaynak bilgilerinin tutarlılığını kontrol et.
    if (
        malicious_count != len(malicious_providers)
        or suspicious_count != len(suspicious_providers)
        or harmless_count != len(harmless_providers)
    ):
        raise ValueError(
            "Provider verdicts and feature counts are inconsistent."
        )

    known_count = (
        malicious_count
        + suspicious_count
        + harmless_count
    )

    # RULE 1-2: Zararlı kaynak kararları.
    # Tek kaynak ve çoklu kaynak kuralları birbirini dışlar.

    if malicious_count >= MULTIPLE_MALICIOUS_THRESHOLD:
        findings.append(
            _create_finding(
                code="REP_MULTIPLE_MALICIOUS",
                title="Multiple malicious verdicts",
                category="indicator",
                rationale=(
                    f"{malicious_count} reputation providers "
                    "reported malicious verdicts."
                ),
                entity=entity,
                providers=malicious_providers,
                basis={
                    "malicious_count": malicious_count,
                    "provider_count": features["provider_count"],
                    "malicious_ratio": features["malicious_ratio"],
                },
            )
        )

    elif malicious_count > 0:
        findings.append(
            _create_finding(
                code="REP_MALICIOUS_VERDICT",
                title="Malicious provider verdict",
                category="indicator",
                rationale=(
                    f"{malicious_count} reputation provider(s) "
                    "reported a malicious verdict."
                ),
                entity=entity,
                providers=malicious_providers,
                basis={
                    "malicious_count": malicious_count,
                    "provider_count": features["provider_count"],
                    "malicious_ratio": features["malicious_ratio"],
                },
            )
        )

    # RULE 3: Şüpheli kaynak kararı.

    if suspicious_count > 0:
        findings.append(
            _create_finding(
                code="REP_SUSPICIOUS_VERDICT",
                title="Suspicious provider verdict",
                category="indicator",
                rationale=(
                    f"{suspicious_count} reputation provider(s) "
                    "reported suspicious activity."
                ),
                entity=entity,
                providers=suspicious_providers,
                basis={
                    "suspicious_count": suspicious_count,
                    "suspicious_ratio": features["suspicious_ratio"],
                },
            )
        )

    # RULE 4: Kara liste eşleşmesi.

    blacklist_count = features["blacklist_match_count"]

    if blacklist_count > 0:
        findings.append(
            _create_finding(
                code="REP_BLACKLIST_MATCH",
                title="Blacklist match detected",
                category="indicator",
                rationale=(
                    f"{blacklist_count} blacklist match(es) "
                    "were identified."
                ),
                entity=entity,
                basis={
                    "blacklist_match_count": blacklist_count,
                    "blacklist_matches": list(
                        cleaned_data["blacklist_matches"]
                    ),
                },
            )
        )

    # RULE 5: Phishing göstergeleri.

    phishing_count = features["phishing_indicator_count"]

    if phishing_count > 0:
        findings.append(
            _create_finding(
                code="REP_PHISHING_DETECTED",
                title="Phishing indicators detected",
                category="indicator",
                rationale=(
                    f"{phishing_count} phishing indicator(s) "
                    "were identified."
                ),
                entity=entity,
                basis={
                    "phishing_indicator_count": phishing_count,
                },
            )
        )

    # RULE 6: Malware göstergeleri.

    malware_count = features["malware_indicator_count"]

    if malware_count > 0:
        findings.append(
            _create_finding(
                code="REP_MALWARE_DETECTED",
                title="Malware indicators detected",
                category="indicator",
                rationale=(
                    f"{malware_count} malware indicator(s) "
                    "were identified."
                ),
                entity=entity,
                basis={
                    "malware_indicator_count": malware_count,
                },
            )
        )

    # RULE 7: Kaynaklar arasında karar çelişkisi.

    if features["has_verdict_conflict"]:
        findings.append(
            _create_finding(
                code="REP_VERDICT_CONFLICT",
                title="Conflicting provider verdicts",
                category="data_quality",
                rationale=(
                    "Reputation providers reported both "
                    "malicious and harmless verdicts."
                ),
                entity=entity,
                providers=sorted(
                    set(malicious_providers + harmless_providers)
                ),
                basis={
                    "malicious_count": malicious_count,
                    "harmless_count": harmless_count,
                },
            )
        )

    # RULE 8: Yetersiz veri.

    if known_count == 0:
        findings.append(
            _create_finding(
                code="REP_INSUFFICIENT_DATA",
                title="Insufficient reputation data",
                category="data_quality",
                rationale=(
                    "No known reputation verdicts are available."
                ),
                entity=entity,
                basis={
                    "provider_count": features["provider_count"],
                    "unknown_count": features["unknown_count"],
                },
            )
        )

    # RULE 9: Kısmen tamamlanan veri toplama işlemi.

    if collection_status == "partial":
        findings.append(
            _create_finding(
                code="REP_PARTIAL_COLLECTION",
                title="Partial reputation collection",
                category="data_quality",
                rationale=(
                    "Some reputation providers could not "
                    "complete data collection."
                ),
                entity=entity,
                basis={
                    "collection_status": collection_status,
                    "provider_count": features["provider_count"],
                },
            )
        )

    return findings