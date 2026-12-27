"""Reputation modülünün risk ve anomali analiz motoru."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from common.envelope import CollectionEnvelope

from ..anomaly.config import AnomalyConfig
from ..anomaly.detector import evaluate_reputation_anomalies
from ..anomaly.snapshot import (
    ReputationSnapshot,
    snapshot_from_cleaned,
)

from ..cleaner import clean_reputation_raw_data
from ..feature_engineering import extract_features_from_cleaned

from .config import RULES_VERSION, RULE_SEVERITIES
from .findings import ReputationAnalysis, ReputationFinding
from .rules import evaluate_reputation_rules


# Bulguların önem derecesine göre sıralanması.
SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def _sort_findings(
    findings: list[ReputationFinding],
) -> list[ReputationFinding]:
    """Bulguları önem derecesine ve kural koduna göre sıralar."""

    return sorted(
        findings,
        key=lambda finding: (
            SEVERITY_ORDER[finding.severity],
            finding.code,
        ),
    )


def _validate_record(
    record: dict[str, Any],
) -> CollectionEnvelope:
    """Ortak JSON kaydını doğrular."""

    if "collection_id" not in record:
        raise ValueError(
            "An existing collection_id is required."
        )

    envelope = CollectionEnvelope.model_validate(record)

    if envelope.module != "reputation":
        raise ValueError(
            "Analysis requires a reputation collection record."
        )

    return envelope


def analyze_reputation(
    record: dict[str, Any],
    *,
    history: Iterable[ReputationSnapshot] | None = None,
    anomaly_config: AnomalyConfig | None = None,
) -> ReputationAnalysis:
    """
    Reputation veri toplama kaydını analiz eder.

    Geçmiş kayıtlar sağlandığında anomali tespiti yapar.
    Orijinal veri toplama kaydını değiştirmez.
    Risk veya güvenilirlik puanı hesaplamaz.
    """

    # 1. Ortak JSON kaydını doğrula.
    envelope = _validate_record(record)

    # 2. Analiz edilecek veriyi belirle.
    if envelope.collection_status == "failed":
        raw_data = {}

        rules_evaluated = [
            "REP_INSUFFICIENT_DATA",
        ]

    else:
        raw_data = envelope.raw_data
        rules_evaluated = list(RULE_SEVERITIES)

    # 3. Veriyi yalnızca bir kez temizle.
    cleaned_data = clean_reputation_raw_data(raw_data)

    # 4. Özellikleri çıkar.
    features = extract_features_from_cleaned(
        cleaned_data
    )

    # 5. Risk kurallarını değerlendir.
    findings = evaluate_reputation_rules(
        entity=envelope.target,
        collection_status=envelope.collection_status,
        cleaned_data=cleaned_data,
        features=features,
    )

    # 6. Geçmiş veri sağlandığında anomali analizi yap.
    if (
        history is not None
        and envelope.collection_status != "failed"
    ):
        current_snapshot = snapshot_from_cleaned(
            envelope,
            cleaned_data,
        )

        anomaly_findings, anomaly_rules = (
            evaluate_reputation_anomalies(
                current_snapshot,
                history,
                config=anomaly_config,
            )
        )

        findings.extend(anomaly_findings)

        rules_evaluated.extend(anomaly_rules)

    # 7. Bütün bulguları birlikte sırala.
    sorted_findings = _sort_findings(findings)

    # 8. Analiz sonucunu oluştur.
    return ReputationAnalysis(
        assessment_id=envelope.assessment_id,
        collection_id=envelope.collection_id,
        entity=envelope.target,
        collection_status=envelope.collection_status,
        analyzed_at=datetime.now(timezone.utc),
        rules_version=RULES_VERSION,
        rules_evaluated=rules_evaluated,
        findings=sorted_findings,
    )