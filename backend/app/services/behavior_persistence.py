"""Behavior API sonucunu ağ veya veritabanı erişimi olmadan kayıt modeline dönüştürür."""

from __future__ import annotations

from datetime import datetime
from uuid import NAMESPACE_URL, UUID, uuid5

from app.schemas.behavior import BehaviorAnalyzeResponse
from app.schemas.behavior_record import (
    REDACTED,
    BehaviorDerivedFeatures,
    BehaviorFindingSnapshot,
    BehaviorObservation,
    BehaviorResultRecord,
    storage_target,
)


def build_behavior_record(
    result: BehaviorAnalyzeResponse,
    *,
    source_id: UUID | None = None,
) -> BehaviorResultRecord:
    """Tek collection için aynı analiz kimliğini üretir. Kaynak kimliği isteğe bağlıdır."""
    if not isinstance(result, BehaviorAnalyzeResponse):
        raise TypeError("BehaviorAnalyzeResponse bekleniyor")
    if result.score_model_version is None:
        raise ValueError("Yeni Behavior kaydı için puan modeli sürümü gerekli")
    analysis = result.analysis
    if result.module != "behavior" or analysis.target != result.target:
        raise ValueError("Behavior analiz hedefi yanıtla eşleşmiyor")
    collected_at = datetime.fromisoformat(result.collected_at.replace("Z", "+00:00"))
    if collected_at != analysis.observed_at:
        raise ValueError("Behavior gözlem zamanı yanıtla eşleşmiyor")

    try:
        target, target_type, host = storage_target(result.target)
    except ValueError:
        # Collector geçersiz girdileri de failed kaydı olarak döndürebilir.
        if result.collection_status != "failed":
            raise ValueError("Analiz hedefi kayda uygun değil") from None
        target = host = REDACTED
        target_type = "url" if "://" in result.target else "domain"

    # Yalnızca kayıt şemasında açıkça tanımlanmış alanları al. Yeni API alanları,
    # ham başlıklar ve yönlendirme adresleri kendiliğinden kalıcı kayda giremez.
    observation = BehaviorObservation.model_validate({
        name: result.normalized_data[name]
        for name in BehaviorObservation.model_fields if name in result.normalized_data
    })
    derived = BehaviorDerivedFeatures.model_validate({
        name: result.features[name]
        for name in BehaviorDerivedFeatures.model_fields if name in result.features
    })
    findings = tuple(
        BehaviorFindingSnapshot(
            code=item.code,
            category=item.category,
            severity=item.severity,
            is_anomaly=item.is_anomaly,
        )
        for item in analysis.findings
    )
    # v1: bir collection bir Behavior çalıştırmasına aittir. Yeniden kayıt
    # denemesinde yeni kimlik üretmek için saate veya süreç belleğine bağımlı olma.
    analysis_id = uuid5(NAMESPACE_URL, f"urn:iti:behavior:analysis:{result.collection_id}")
    return BehaviorResultRecord(
        analysis_id=analysis_id,
        assessment_id=result.assessment_id,
        collection_id=result.collection_id,
        target=target,
        target_type=target_type,
        host=host,
        source_id=source_id,
        collection_status=result.collection_status,
        collection_error={
            "success": None,
            "partial": "collection_partial",
            "failed": "collection_failed",
        }[result.collection_status],
        observation=observation,
        derived_features=derived,
        confidence_score=result.confidence_score,
        confidence_checks=result.confidence_checks,
        risk_score=result.risk_score,
        risk_contributions=result.risk_contributions,
        score_model_version=result.score_model_version,
        rules_version=analysis.rules_version,
        rules_evaluated=tuple(analysis.rules_evaluated),
        findings_snapshot=findings,
        observed_at=analysis.observed_at,
        analyzed_at=analysis.analyzed_at,
    )
