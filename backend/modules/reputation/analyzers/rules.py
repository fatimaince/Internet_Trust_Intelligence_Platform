"""Reputation modülü için risk tespit kuralları."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, get_args

from common.envelope import CollectionStatus

from .config import (
    MULTIPLE_MALICIOUS_THRESHOLD,
    RULE_SEVERITIES,
)
from .findings import FindingCategory, ReputationFinding
from ..providers.virustotal import OUTDATED_SCAN, SITE_VERDICT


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


def malicious_finding(
    entity: str, malicious_providers: list[str], provider_count: int,
    malicious_ratio: float | None,
) -> ReputationFinding | None:
    """Use the same labels, severity and basis after evidence filtering."""
    malicious_count = len(malicious_providers)
    if malicious_count >= MULTIPLE_MALICIOUS_THRESHOLD:
        return _create_finding(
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
                "provider_count": provider_count,
                "malicious_ratio": malicious_ratio,
            },
        )

    elif malicious_count > 0:
        return _create_finding(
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
                "provider_count": provider_count,
                "malicious_ratio": malicious_ratio,
            },
        )
    return None


def suspicious_finding(
    entity: str, providers: list[str], ratio: float | None,
) -> ReputationFinding:
    return _create_finding(
        code="REP_SUSPICIOUS_VERDICT",
        title="Suspicious provider verdict",
        category="indicator",
        rationale=f"{len(providers)} reputation provider(s) reported suspicious activity.",
        entity=entity,
        providers=providers,
        basis={"suspicious_count": len(providers), "suspicious_ratio": ratio},
    )


# Gösterge kuralları: alan, sayaç, başlık ve açıklama.
INDICATOR_RULES = {
    "REP_BLACKLIST_MATCH": (
        "blacklist_matches", "blacklist_match_count",
        "Blacklist match detected", "blacklist match(es) were identified.",
    ),
    "REP_PHISHING_DETECTED": (
        "phishing_indicators", "phishing_indicator_count",
        "Phishing indicators detected", "phishing indicator(s) were identified.",
    ),
    "REP_MALWARE_DETECTED": (
        "malware_indicators", "malware_indicator_count",
        "Malware indicators detected", "malware indicator(s) were identified.",
    ),
}


def indicator_finding(
    entity: str, code: str, count: int, values: Sequence[str],
) -> ReputationFinding:
    """Use the same labels and basis before and after evidence filtering."""
    field, counter, title, description = INDICATOR_RULES[code]
    basis: dict[str, Any] = {counter: count}
    if field == "blacklist_matches":
        basis[field] = list(values)
    return _create_finding(
        code=code,
        title=title,
        category="indicator",
        rationale=f"{count} {description}",
        entity=entity,
        basis=basis,
    )


# Yalnızca bu kaynaklar, karar eşiğinin altında kalan uyarıyı threat_type ile bildirir.
WEAK_SIGNAL_SOURCES = frozenset({"virustotal", "abuseipdb"})

# Kararın dayanağını açıklayan, puan eklemeyen bilgiler: threat_type -> (kod, başlık, açıklama).
NOTES = {
    SITE_VERDICT: (
        "REP_SITE_VERDICT", "Uyarı sayfanın sitesine ait",
        "Kaynak bu sayfayı tanımıyor, ancak bulunduğu siteyi işaretlemiş. Sayfa bu yüzden şüpheli sayıldı.",
    ),
    OUTDATED_SCAN: (
        "REP_OUTDATED_SCAN", "Eski tarama",
        "Kaynaktaki temiz sonuç eski olduğu için güncel kabul edilmedi.",
    ),
}


def _noted_providers(cleaned_data: dict[str, Any], threat_type: str) -> list[str]:
    return sorted({item["provider"] for item in cleaned_data["indicators"]
                   if item.get("provider") == "virustotal" and item.get("threat_type") == threat_type})


def _weak_signal_providers(cleaned_data: dict[str, Any]) -> list[str]:
    return sorted({
        item["provider"] for item in cleaned_data["indicators"]
        if item.get("provider") in WEAK_SIGNAL_SOURCES and item.get("threat_type")
        and item["threat_type"] not in NOTES
        and item.get("verdict") in {"harmless", "unknown"}
    })


def insufficient_data_finding(
    entity: str, features: Mapping[str, Any],
) -> ReputationFinding:
    return _create_finding(
        code="REP_INSUFFICIENT_DATA",
        title="Insufficient reputation data",
        category="data_quality",
        rationale="No known reputation verdicts are available.",
        entity=entity,
        basis={
            "provider_count": features["provider_count"],
            "unknown_count": features["unknown_count"],
        },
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

    malicious = malicious_finding(
        entity, malicious_providers, features["provider_count"], features["malicious_ratio"],
    )
    if malicious is not None:
        findings.append(malicious)

    # RULE 3: Şüpheli kaynak kararı.

    if suspicious_count > 0:
        findings.append(suspicious_finding(
            entity, suspicious_providers, features["suspicious_ratio"],
        ))

    # RULE 4-6: Kara liste, phishing ve malware göstergeleri.

    for code, (field, counter, _, _) in INDICATOR_RULES.items():
        if features[counter] > 0:
            findings.append(indicator_finding(
                entity, code, features[counter], cleaned_data[field],
            ))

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

    # Karar eşiğinin altındaki uyarıyı gizleme, ama puan da verme.

    weak = _weak_signal_providers(cleaned_data)
    if weak:
        findings.append(_create_finding(
            code="REP_WEAK_SIGNAL",
            title="Zayıf uyarı",
            category="data_quality",
            rationale="Kaynak düşük düzeyde bir uyarı bildirdi. Karar eşiğinin altında kaldığı için puanlanmadı.",
            entity=entity,
            providers=weak,
        ))

    for threat_type, (code, title, rationale) in NOTES.items():
        noted = _noted_providers(cleaned_data, threat_type)
        if noted:
            findings.append(_create_finding(
                code=code, title=title, category="data_quality",
                rationale=rationale, entity=entity, providers=noted,
            ))

    # RULE 8: Yetersiz veri.

    if known_count == 0:
        findings.append(insufficient_data_finding(entity, features))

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