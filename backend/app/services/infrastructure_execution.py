"""Common-contract execution entry point for the Infrastructure module.

The existing collector, analysis, scoring and persistence pipeline remains the
source of truth. This service only orchestrates that pipeline and projects its
persisted output into AssessmentModuleRun.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from app.database.repositories import AnalysisRepository, EvidenceRepository, FindingRepository
from app.schemas.assessment import AssessmentModuleRun
from app.schemas.integration import ModuleResult
from app.services import infrastructure_read
from app.services.infrastructure_analysis import request_analysis, run_analysis
from app.services.infrastructure_assessment import build_assessment_module_run
from common.envelope import CollectionEnvelope, new_uuid


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Assessment timestamps must be timezone-aware")
    return parsed


def load_saved_envelopes(collection_ids: tuple[str, ...]) -> tuple[CollectionEnvelope, ...]:
    """Load the exact envelopes written by common.envelope.save_record."""
    records: list[CollectionEnvelope] = []
    root = Path("data") / "infrastructure"
    for collection_id in collection_ids:
        # Validate before using the identifier as a path component.
        UUID(collection_id)
        path = root / f"{collection_id}.json"
        with path.open("r", encoding="utf-8") as stream:
            records.append(CollectionEnvelope.model_validate(json.load(stream)))
    return tuple(records)


def _reference_ids(rows: list[dict]) -> tuple[UUID, ...]:
    return tuple(UUID(str(row["id"])) for row in rows if row.get("id"))


def _collection_status(envelopes: tuple[CollectionEnvelope, ...]) -> str | None:
    statuses = {item.collection_status for item in envelopes}
    if not statuses:
        return None
    return next(iter(statuses)) if len(statuses) == 1 else "partial"


def execute_infrastructure(
    client: Any,
    collector: Any,
    target: str,
    *,
    assessment_id: UUID,
    module_run_id: UUID | None = None,
    requested_by: str = "assessment",
    max_concurrent: int = 5,
    reuse_minutes: int = 5,
    stale_minutes: int = 15,
    history_limit: int = 5,
) -> AssessmentModuleRun:
    """Run Infrastructure and return a validated common AssessmentModuleRun.

    A caller supplies the shared assessment ID. The local analysis and module
    run IDs remain independent. Existing risk/confidence calculations are not
    repeated or modified here.
    """
    assessment_id = UUID(str(assessment_id))
    module_run_id = UUID(str(module_run_id)) if module_run_id else UUID(new_uuid())

    request = request_analysis(
        client,
        target,
        requested_by=requested_by,
        max_concurrent=max_concurrent,
        reuse_minutes=reuse_minutes,
        stale_minutes=stale_minutes,
        reuse_active=False,
    )
    row = request.row
    analysis_id = UUID(str(row["id"]))

    if request.reused:
        status = "pending" if row["status"] == "pending" else "running"
        return build_assessment_module_run(
            result=ModuleResult(
                module="infrastructure",
                entity=row["domain"],
                risk_score=None,
                confidence_score=None,
                analyzed_at=_parse_datetime(row.get("created_at")) or datetime.now(timezone.utc),
            ),
            assessment_id=assessment_id,
            module_run_id=module_run_id,
            analysis_id=analysis_id,
            collection_records=(),
            execution_status=status,
            started_at=_parse_datetime(row.get("started_at")),
            completed_at=None,
            persistence_status="not_attempted",
            data_quality="unknown",
        )

    collection_ids = run_analysis(
        client,
        collector,
        row["id"],
        row["domain"],
        assessment_id=assessment_id,
        history_limit=history_limit,
    )

    final_row = AnalysisRepository(client).get_for_module(row["id"], "infrastructure")
    if final_row is None:
        raise RuntimeError("Infrastructure analysis record disappeared during execution")

    envelopes = load_saved_envelopes(collection_ids)
    collection_status = _collection_status(envelopes)

    # Keep every persisted reference, including partial writes on failed runs.
    finding_ids = _reference_ids(FindingRepository(client).list_for_analysis(row["id"]))
    evidence_ids = _reference_ids(EvidenceRepository(client).list_for_analysis(row["id"]))

    # A completed pipeline with partial collection is a partial module run,
    # not a completed run. Preserve its valid module scores unchanged.
    if final_row["status"] == "completed" and collection_status in ("success", "partial"):
        execution_status = "partial" if collection_status == "partial" else "completed"
        result = ModuleResult.model_validate(infrastructure_read.get_module_result(client, final_row))
        data_quality = "partial" if collection_status == "partial" else "sufficient"
        persistence_status = "saved"
        error_code = "collection_partial" if collection_status == "partial" else None
    else:
        execution_status = "failed"
        result = ModuleResult(
            module="infrastructure",
            entity=final_row["domain"],
            risk_score=None,
            confidence_score=None,
            analyzed_at=_parse_datetime(final_row.get("completed_at")) or datetime.now(timezone.utc),
        )
        data_quality = "insufficient"
        persistence_status = "failed"
        error_code = "analysis_failed"
        if collection_status is None:
            collection_status = "failed"

    return build_assessment_module_run(
        result=result,
        assessment_id=assessment_id,
        module_run_id=module_run_id,
        analysis_id=analysis_id,
        collection_records=envelopes,
        execution_status=execution_status,
        started_at=_parse_datetime(final_row.get("started_at")),
        completed_at=_parse_datetime(final_row.get("completed_at")),
        collection_status=collection_status,
        persistence_status=persistence_status,
        data_quality=data_quality,
        score_model_version=final_row.get("score_model_version") if execution_status in ("completed", "partial") else None,
        finding_ids=finding_ids,
        evidence_ids=evidence_ids,
        error_code=error_code,
    )


__all__ = ["execute_infrastructure", "load_saved_envelopes"]
