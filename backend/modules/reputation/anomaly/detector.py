"""Reputation anomali tespit motoru."""

from __future__ import annotations

from collections.abc import Iterable

from ..analyzers.findings import ReputationFinding

from .baseline import get_common_providers, select_baselines
from .config import AnomalyConfig
from .rules import (
    _can_compare_indicators,
    evaluate_anomaly_rules,
)
from .snapshot import ReputationSnapshot


# Geçmiş referans bulunamadığında kullanılacak bildirim kodu.
NO_BASELINE_CODE = "REP_NO_BASELINE"


# Gösterge karşılaştırması gerektiren anomali kuralları.
INDICATOR_RULES = frozenset({
    "REP_NEW_BLACKLIST_MATCH",
    "REP_NEW_PHISHING_INDICATOR",
    "REP_NEW_MALWARE_INDICATOR",
})


def _create_no_baseline_finding(
    current: ReputationSnapshot,
) -> ReputationFinding:
    """
    Karşılaştırılabilir geçmiş veri bulunmadığında
    bilgilendirme amaçlı bulgu oluşturur.
    """

    return ReputationFinding(
        code=NO_BASELINE_CODE,
        title="No comparable reputation baseline",
        category="data_quality",
        severity="info",
        rationale=(
            "No suitable historical reputation record "
            "is available for comparison."
        ),
        entity=current.entity,
        providers=[],
        basis={
            "current_collection_id": str(
                current.collection_id
            ),
            "observed_at": current.observed_at.isoformat(),
            "usable_baselines": 0,
        },
        is_anomaly=False,
    )


def _get_comparable_rules(
    current: ReputationSnapshot,
    previous: ReputationSnapshot,
    config: AnomalyConfig,
) -> set[str]:
    """
    İki snapshot arasında hangi anomali kurallarının
    güvenilir şekilde değerlendirilebileceğini belirler.
    """

    comparable_rules: set[str] = set()

    common_providers = get_common_providers(
        current,
        previous,
    )

    # Tek bir ortak sağlayıcı karar değişimi için yeterlidir.
    if common_providers:
        comparable_rules.add(
            "REP_NEW_MALICIOUS_VERDICT"
        )

    # Oran karşılaştırması için minimum ortak kaynak sayısı.
    if len(common_providers) >= config.min_common_providers:
        comparable_rules.add(
            "REP_MALICIOUS_RATIO_SPIKE"
        )

    # Karar çelişkisi için en az iki kaynak gerekir.
    if len(common_providers) >= 2:
        comparable_rules.add(
            "REP_NEW_VERDICT_CONFLICT"
        )

    # Gösterge listeleri yalnızca uygun kayıtlarla karşılaştırılır.
    if _can_compare_indicators(current, previous):
        comparable_rules.update(INDICATOR_RULES)

    return comparable_rules


def evaluate_reputation_anomalies(
    current: ReputationSnapshot,
    history: Iterable[ReputationSnapshot],
    config: AnomalyConfig | None = None,
) -> tuple[list[ReputationFinding], list[str]]:
    """
    Anomali bulgularını ve değerlendirilen kuralları döndürür.
    """

    if config is None:
        config = AnomalyConfig()

    if current.collection_status == "failed":
        return [], []

    baselines = select_baselines(
        current,
        history,
        config=config,
    )

    if not baselines:
        return [
            _create_no_baseline_finding(current)
        ], []

    findings: list[ReputationFinding] = []
    evaluated_rules: set[str] = set()

    for previous in baselines:

        comparable_rules = _get_comparable_rules(
            current,
            previous,
            config,
        )

        pending_rules = comparable_rules - evaluated_rules

        if not pending_rules:
            continue

        detected = evaluate_anomaly_rules(
            current,
            previous,
            config=config,
        )

        for finding in detected:
            if finding.code in pending_rules:
                findings.append(finding)

        evaluated_rules.update(pending_rules)

    if not evaluated_rules:
        return [
            _create_no_baseline_finding(current)
        ], []

    return findings, sorted(evaluated_rules)


def detect_reputation_anomalies(
    current: ReputationSnapshot,
    history: Iterable[ReputationSnapshot],
    config: AnomalyConfig | None = None,
) -> list[ReputationFinding]:
    """
    Mevcut anomali tespit arayüzünü korur.
    Yalnızca bulguları döndürür.
    """

    findings, _ = evaluate_reputation_anomalies(
        current,
        history,
        config=config,
    )

    return findings