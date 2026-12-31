"""Infrastructure sonuçlarını ortak AssessmentModuleRun sözleşmesine yansıtır.

Bu adaptör analiz motorunu çalıştırmaz ve veri toplamaz. Mevcut Infrastructure
pipeline'ından gelen ModuleResult/envelope kayıtlarını doğrulayıp yalnızca
ortak sözleşmenin izin verdiği referans ve skor alanlarını taşır.
"""
from __future__ import annotations

from datetime import datetime
from typing import Iterable, Literal
from uuid import UUID

from app.schemas.assessment import AssessmentModuleRun, ErrorCode, RunStatus
from app.schemas.integration import ModuleResult
from common.envelope import CollectionEnvelope, CollectionStatus


def build_assessment_module_run(
    *,
    result: ModuleResult,
    assessment_id: UUID,
    module_run_id: UUID,
    analysis_id: UUID | None,
    collection_records: Iterable[CollectionEnvelope | dict],
    execution_status: RunStatus,
    started_at: datetime | None,
    completed_at: datetime | None,
    collection_status: CollectionStatus | None = None,
    persistence_status: Literal["not_attempted", "saved", "failed", "conflict"] = "saved",
    data_quality: Literal["unknown", "sufficient", "partial", "insufficient"] = "unknown",
    score_model_version: str | None = None,
    finding_ids: tuple[UUID, ...] = (),
    evidence_ids: tuple[UUID, ...] = (),
    error_code: ErrorCode | None = None,
) -> AssessmentModuleRun:
    """Build a validated shared run from existing Infrastructure outputs.

    Collection envelopes are validated before projection. No IDs are invented:
    finding/evidence references must be supplied by the persistence/read layer.
    Existing risk and confidence values, including a real zero, are passed
    through unchanged by AssessmentModuleRun.from_result.
    """
    if result.module != "infrastructure":
        raise ValueError("Infrastructure sonucu bekleniyordu")

    envelopes = tuple(
        record if isinstance(record, CollectionEnvelope)
        else CollectionEnvelope.model_validate(record)
        for record in collection_records
    )

    if any(envelope.module != "infrastructure" for envelope in envelopes):
        raise ValueError("Infrastructure dışı collection kaydı")

    return AssessmentModuleRun.from_result(
        result,
        assessment_id=assessment_id,
        envelopes=envelopes,
        module_run_id=module_run_id,
        analysis_id=analysis_id,
        execution_status=execution_status,
        **({"collection_status": collection_status} if not envelopes and collection_status is not None else {}),
        started_at=started_at,
        completed_at=completed_at,
        persistence_status=persistence_status,
        data_quality=data_quality,
        score_model_version=score_model_version,
        finding_ids=finding_ids,
        evidence_ids=evidence_ids,
        error_code=error_code,
    )


__all__ = ["build_assessment_module_run"]
