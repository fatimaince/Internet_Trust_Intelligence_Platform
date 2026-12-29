"""Application service for the synchronous Behavior analysis pipeline.

The service uses the same common CollectionEnvelope as every other module. It
accepts a caller-owned assessment_id so a future shared orchestrator can run
Domain, Infrastructure, Behavior and Reputation under one assessment.
The API layer persists validated results separately from the analysis.
"""

from __future__ import annotations

from uuid import UUID

from app.schemas.behavior import BehaviorAnalyzeResponse
from common.envelope import CollectionEnvelope, new_uuid
from modules.behavior.analysis import analyze_behavior_collection, carry_behavior_analysis
from modules.behavior.collector import collect
from modules.behavior.feature_engineering import engineer_behavior_features
from modules.behavior.normalization import normalize_behavior_data


def run_behavior_analysis(
    target: str,
    *,
    assessment_id: UUID | str | None = None,
) -> BehaviorAnalyzeResponse:
    """Collect → normalize → feature engineering → analysis → envelope binding."""

    resolved_assessment_id = str(UUID(str(assessment_id))) if assessment_id is not None else new_uuid()
    raw_record = collect(target, assessment_id=resolved_assessment_id)
    envelope = CollectionEnvelope.model_validate(raw_record)

    if envelope.module != "behavior":
        raise ValueError("Collector behavior dışı bir envelope döndürdü")
    if envelope.assessment_id != resolved_assessment_id:
        raise ValueError("Collector assessment_id değerini değiştirdi")

    normalized = normalize_behavior_data(envelope.raw_data)
    features = engineer_behavior_features(normalized)
    analysis = analyze_behavior_collection(envelope, features=features)
    carried = carry_behavior_analysis(analysis, envelope=envelope)

    contributions = {}
    codes = {item.code for item in analysis.findings}
    assessable = (
        envelope.collection_status == "success"
        and "HTTP_STATUS_OBSERVED" in codes
        and bool(codes & {"HTTPS_USED", "HTTPS_NOT_USED"})
    )
    if assessable:
        # Count transport exposure once, even when a downgrade ends on HTTP.
        if "HTTPS_REDIRECT_DOWNGRADE" in codes:
            contributions["HTTPS_REDIRECT_DOWNGRADE"] = 50
        elif "HTTPS_NOT_USED" in codes:
            contributions["HTTPS_NOT_USED"] = 40
        if "HTTPS_USED" in codes and "HSTS_NOT_EFFECTIVE" in codes:
            contributions["HSTS_NOT_EFFECTIVE"] = 10
        if features["is_html_content"] and "CSP_MISSING" in codes:
            contributions["CSP_MISSING"] = 5

    return BehaviorAnalyzeResponse(
        risk_score=sum(contributions.values()) if assessable else None,
        risk_contributions=contributions,
        module="behavior",
        collection_id=carried.collection_id,
        assessment_id=carried.assessment_id,
        target=envelope.target,
        collection_status=envelope.collection_status,
        collected_at=envelope.collected_at,
        collection_error=envelope.error,
        normalized_data=normalized.model_dump(mode="json", by_alias=True),
        features=features,
        analysis=analysis,
    )


__all__ = ["run_behavior_analysis"]
