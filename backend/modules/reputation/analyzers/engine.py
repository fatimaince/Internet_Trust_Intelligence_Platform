"""Reputation modülünün risk analiz motoru."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from common.envelope import CollectionEnvelope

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
    """
    Bulguları önem derecesine göre sıralar.

    Aynı önem seviyesindeki bulgular,
    kural koduna göre alfabetik sıralanır.
    """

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
    """
    Ortak JSON kaydını doğrular.

    Yalnızca Reputation modülüne ait
    veri toplama kayıtlarını kabul eder.
    """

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
) -> ReputationAnalysis:
    """
    Reputation veri toplama kaydını analiz eder.

    İşlem adımları:
    1. Ortak JSON doğrulaması
    2. Veri temizleme
    3. Özellik çıkarımı
    4. Risk kurallarının değerlendirilmesi
    5. Bulguların sıralanması
    6. Analiz sonucunun oluşturulması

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

    # 4. Temizlenmiş veriden özellikleri çıkar.
    features = extract_features_from_cleaned(
        cleaned_data
    )


    # 5. Risk kurallarını çalıştır.
    findings = evaluate_reputation_rules(
        entity=envelope.target,
        collection_status=envelope.collection_status,
        cleaned_data=cleaned_data,
        features=features,
    )

    # 6. Bulguları önem derecesine göre sırala.
    sorted_findings = _sort_findings(findings)

    # 7. Analiz sonucunu oluştur.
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