"""Authenticated Behavior Analysis endpoint."""

import logging
from uuid import UUID

from fastapi import APIRouter, Depends, Response

from app.api.deps import get_db, require_api_key
from app.api.errors import api_error
from app.database.behavior_repository import BehaviorRepositoryError, BehaviorResultRepository
from app.schemas.behavior import (
    BehaviorAnalyzeRequest, BehaviorAnalyzeResponse, SavedAnalysis, SavedBehaviorResponse, SavedFinding,
)
from app.services.behavior_execution import execute_behavior
from modules.behavior.analysis import RULES, BehaviorFeatureValidationError
from modules.behavior.normalization import BehaviorNormalizationError

log = logging.getLogger("itintel.behavior")

router = APIRouter(
    prefix="/api/behavior",
    tags=["behavior"],
    dependencies=[Depends(require_api_key)],
)


@router.post(
    "/analyze",
    response_model=BehaviorAnalyzeResponse,
    summary="HTTP davranış analizini çalıştır",
    description=(
        "Bir HTTP(S) hedefi için güvenli HTTP toplama, normalizasyon, feature "
        "engineering ve açıklanabilir Behavior kurallarını çalıştırır. "
        "HTTP risk puanı yalnızca yeterli gözlem varsa hesaplanır. Ortak orchestrator varsa "
        "aynı assessment_id istek gövdesinden verilebilir."
    ),
)
def analyze_behavior_target(body: BehaviorAnalyzeRequest) -> BehaviorAnalyzeResponse:
    try:
        return execute_behavior(body.target, assessment_id=body.assessment_id)
    except (BehaviorNormalizationError, BehaviorFeatureValidationError, ValueError) as exc:
        raise api_error(422, "behavior_analysis_invalid", "Behavior girdisi doğrulanamadı.") from exc
    except Exception as exc:
        log.error("Behavior analizi başarısız oldu")
        raise api_error(
            500,
            "behavior_analysis_failed",
            "Behavior analizi sırasında beklenmeyen bir hata oluştu.",
        ) from exc


_RULE_TITLES = {rule.code: rule.title for rule in RULES}


@router.get("/analyses", response_model=SavedBehaviorResponse, summary="Kayıtlı Behavior raporunu aç")
def get_saved_behavior(
    response: Response,
    analysis_id: UUID | None = None,
    assessment_id: UUID | None = None,
    client=Depends(get_db),
) -> SavedBehaviorResponse:
    """Read an exact analysis or the latest saved run for one assessment."""
    if (analysis_id is None) == (assessment_id is None):
        raise api_error(422, "invalid_lookup", "Tek bir analiz veya değerlendirme kimliği girin.")

    repository = BehaviorResultRepository(client)
    try:
        if analysis_id is not None:
            record = repository.get(analysis_id)
        else:
            rows = repository.list_for_assessment(assessment_id, limit=1)
            record = rows[0] if rows else None
    except BehaviorRepositoryError:
        raise api_error(503, "behavior_read_failed", "Kayıt okunamadı.") from None

    if (record is None
            or (analysis_id is not None and record.analysis_id != analysis_id)
            or (assessment_id is not None and record.assessment_id != assessment_id)):
        raise api_error(404, "behavior_not_found", "Kayıtlı Behavior analizi bulunamadı.")

    response.headers["Cache-Control"] = "no-store"
    return SavedBehaviorResponse(
        analysis_id=record.analysis_id,
        assessment_id=record.assessment_id,
        collection_id=record.collection_id,
        target=record.target,
        collection_status=record.collection_status,
        collection_error=record.collection_error,
        references=repository.references(record),
        confidence_score=record.confidence_score,
        confidence_checks=record.confidence_checks,
        risk_score=record.risk_score,
        risk_contributions=record.risk_contributions,
        score_model_version=record.score_model_version,
        normalized_data=record.observation,
        has_hsts=record.derived_features.has_hsts,
        has_csp=record.derived_features.has_csp,
        analysis=SavedAnalysis(
            observed_at=record.observed_at,
            analyzed_at=record.analyzed_at,
            rules_version=record.rules_version,
            rules_evaluated=record.rules_evaluated,
            findings=[
                SavedFinding(**finding.model_dump(), title=_RULE_TITLES[finding.code])
                for finding in record.findings_snapshot
            ],
        ),
    )
