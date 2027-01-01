"""Reputation anomali tespit kuralları."""

from __future__ import annotations

from typing import Any

from app.schemas.integration import Severity

from ..analyzers.findings import ReputationFinding

from .baseline import get_common_providers, select_baselines
from .config import AnomalyConfig
from .snapshot import ReputationSnapshot


def _create_anomaly(
    *,
    code: str,
    title: str,
    severity: Severity,
    rationale: str,
    current: ReputationSnapshot,
    previous: ReputationSnapshot,
    providers: list[str] | None = None,
    basis: dict[str, Any] | None = None,
) -> ReputationFinding:
    """Standart bir Reputation anomali bulgusu oluşturur."""

    comparison_basis = {
        "previous_collection_id": str(previous.collection_id),
        "current_collection_id": str(current.collection_id),
        "previous_observed_at": previous.observed_at.isoformat(),
        "current_observed_at": current.observed_at.isoformat(),
    }

    if basis:
        comparison_basis.update(basis)

    return ReputationFinding(
        code=code,
        title=title,
        severity=severity,
        category="anomaly",
        rationale=rationale,
        entity=current.entity,
        providers=providers or [],
        basis=comparison_basis,
        is_anomaly=True,
    )


def _has_verdict_conflict(
    snapshot: ReputationSnapshot,
    providers: set[str],
) -> bool:
    """Ortak kaynaklar arasındaki karar çelişkisini kontrol eder."""

    verdicts = {
        snapshot.provider_verdicts[provider]
        for provider in providers
    }

    return (
        "malicious" in verdicts
        and "harmless" in verdicts
    )


def _can_compare_indicators(
    current: ReputationSnapshot,
    previous: ReputationSnapshot,
) -> bool:
    """
    Gösterge listelerinin karşılaştırılabilirliğini kontrol eder.

    İki kaydın da başarılı olması ve aynı sağlayıcı
    kümesine sahip olması gerekir.
    """

    if current.scope_version != previous.scope_version:
        return False

    if not (current.indicators_known and previous.indicators_known):
        return False

    if current.collection_status != "success":
        return False

    if previous.collection_status != "success":
        return False

    current_providers = set(current.provider_verdicts)
    previous_providers = set(previous.provider_verdicts)

    return (
        bool(current_providers)
        and current_providers == previous_providers
    )


def evaluate_anomaly_rules(
    current: ReputationSnapshot,
    previous: ReputationSnapshot,
    config: AnomalyConfig | None = None,
) -> list[ReputationFinding]:
    """
    Güncel ve geçmiş Reputation kayıtlarını karşılaştırır.

    Altı farklı anomali kuralını değerlendirir.
    Orijinal snapshot verilerini değiştirmez.
    Risk puanı hesaplamaz.
    """

    if config is None:
        config = AnomalyConfig()

    findings: list[ReputationFinding] = []

    # Geçmiş kaydın karşılaştırmaya uygunluğunu doğrula.
    valid_baselines = select_baselines(
        current,
        [previous],
        config=config,
    )

    if not valid_baselines:
        return []

    # İki kayıtta da bilinen karar veren ortak sağlayıcılar.
    common_providers = get_common_providers(
        current,
        previous,
    )

    # RULE 1: Yeni zararlı kaynak kararı.

    new_malicious_providers = sorted(
        provider
        for provider in common_providers
        if (
            previous.provider_verdicts[provider] == "harmless"
            and current.provider_verdicts[provider] == "malicious"
        )
    )

    if new_malicious_providers:
        findings.append(
            _create_anomaly(
                code="REP_NEW_MALICIOUS_VERDICT",
                title="New malicious verdict detected",
                severity="high",
                rationale=(
                    "One or more providers changed their "
                    "verdict from harmless to malicious."
                ),
                current=current,
                previous=previous,
                providers=new_malicious_providers,
                basis={
                    "changed_provider_count": len(
                        new_malicious_providers
                    ),
                    "previous_verdict": "harmless",
                    "current_verdict": "malicious",
                },
            )
        )

    # RULE 2: Zararlı karar oranında ani artış.

    common_count = len(common_providers)

    if common_count >= config.min_common_providers:

        previous_malicious = sum(
            previous.provider_verdicts[provider] == "malicious"
            for provider in common_providers
        )

        current_malicious = sum(
            current.provider_verdicts[provider] == "malicious"
            for provider in common_providers
        )

        previous_ratio = previous_malicious / common_count
        current_ratio = current_malicious / common_count

        ratio_change = (
            current_malicious - previous_malicious
        ) / common_count

        if ratio_change >= config.malicious_ratio_spike:
            findings.append(
                _create_anomaly(
                    code="REP_MALICIOUS_RATIO_SPIKE",
                    title="Malicious verdict ratio increased",
                    severity="high",
                    rationale=(
                        "The malicious verdict ratio increased "
                        "by at least the configured threshold."
                    ),
                    current=current,
                    previous=previous,
                    providers=sorted(common_providers),
                    basis={
                        "previous_ratio": previous_ratio,
                        "current_ratio": current_ratio,
                        "ratio_change": ratio_change,
                        "threshold": config.malicious_ratio_spike,
                        "common_provider_count": common_count,
                    },
                )
            )

    # Gösterge karşılaştırması için veri kapsamını kontrol et.

    if _can_compare_indicators(current, previous):

        # RULE 3: Yeni kara liste eşleşmesi.

        new_blacklist_matches = (
            current.blacklist_matches
            - previous.blacklist_matches
        )

        if new_blacklist_matches:
            findings.append(
                _create_anomaly(
                    code="REP_NEW_BLACKLIST_MATCH",
                    title="New blacklist match detected",
                    severity="medium",
                    rationale=(
                        "New blacklist matches were observed "
                        "compared with the previous collection."
                    ),
                    current=current,
                    previous=previous,
                    basis={
                        "new_matches": sorted(
                            new_blacklist_matches
                        ),
                        "new_match_count": len(
                            new_blacklist_matches
                        ),
                    },
                )
            )

        # RULE 4: Yeni phishing göstergesi.

        new_phishing = (
            current.phishing_indicators
            - previous.phishing_indicators
        )

        if new_phishing:
            findings.append(
                _create_anomaly(
                    code="REP_NEW_PHISHING_INDICATOR",
                    title="New phishing indicator detected",
                    severity="high",
                    rationale=(
                        "New phishing indicators were observed "
                        "compared with the previous collection."
                    ),
                    current=current,
                    previous=previous,
                    basis={
                        "new_indicators": sorted(new_phishing),
                        "new_indicator_count": len(new_phishing),
                    },
                )
            )

        # RULE 5: Yeni malware göstergesi.

        new_malware = (
            current.malware_indicators
            - previous.malware_indicators
        )

        if new_malware:
            findings.append(
                _create_anomaly(
                    code="REP_NEW_MALWARE_INDICATOR",
                    title="New malware indicator detected",
                    severity="high",
                    rationale=(
                        "New malware indicators were observed "
                        "compared with the previous collection."
                    ),
                    current=current,
                    previous=previous,
                    basis={
                        "new_indicators": sorted(new_malware),
                        "new_indicator_count": len(new_malware),
                    },
                )
            )

    # RULE 6: Yeni karar çelişkisi.

    previous_conflict = _has_verdict_conflict(
        previous,
        common_providers,
    )

    current_conflict = _has_verdict_conflict(
        current,
        common_providers,
    )

    if current_conflict and not previous_conflict:
        findings.append(
            _create_anomaly(
                code="REP_NEW_VERDICT_CONFLICT",
                title="New provider verdict conflict",
                severity="medium",
                rationale=(
                    "Comparable providers now report both "
                    "malicious and harmless verdicts."
                ),
                current=current,
                previous=previous,
                providers=sorted(common_providers),
                basis={
                    "previous_conflict": previous_conflict,
                    "current_conflict": current_conflict,
                },
            )
        )

    return findings