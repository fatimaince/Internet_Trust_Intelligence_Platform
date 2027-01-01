"""Project one Behavior execution onto the shared assessment contract."""

from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from app.schemas.assessment import AssessmentModuleRun, ErrorCode, RunStatus
from app.schemas.behavior import BehaviorAnalyzeResponse
from app.services.behavior_execution import execute_behavior
from app.services.behavior_result import to_behavior_module_result


def build_behavior_module_run(
    response: BehaviorAnalyzeResponse,
    *,
    assessment_id: UUID,
    module_run_id: UUID,
    started_at: datetime,
    completed_at: datetime,
) -> AssessmentModuleRun:
    """Project a finished response without collecting, scoring or saving again."""
    if response.module != "behavior" or response.assessment_id != assessment_id:
        raise ValueError("Behavior response does not belong to this assessment")
    if (response.persistence_status == "saved") != (response.analysis_id is not None):
        raise ValueError("Only a saved Behavior response may reference an analysis")

    result = to_behavior_module_result(response)
    status: RunStatus
    quality: Literal["sufficient", "partial", "insufficient"]
    error: ErrorCode | None = None
    if response.collection_status == "failed":
        status, quality, error = "failed", "insufficient", "collection_failed"
    elif response.collection_status == "partial":
        status, quality, error = "partial", "partial", "collection_partial"
    else:
        status = "completed"
        quality = "sufficient" if result.risk_score is not None else "insufficient"
        if response.persistence_status == "failed":
            error = "storage_failed"
        elif response.persistence_status == "conflict":
            error = "storage_conflict"

    # The response carries the effective status after normalization. Rebuilding
    # an envelope would lose that distinction and require fabricating raw data.
    if response.references and response.analysis_id is None:
        raise ValueError("Behavior references require a saved analysis")
    return AssessmentModuleRun(
        assessment_id=assessment_id,
        module_run_id=module_run_id,
        module=result.module,
        analysis_id=response.analysis_id,
        collection_ids=(response.collection_id,),
        started_at=started_at,
        completed_at=completed_at,
        execution_status=status,
        collection_status=response.collection_status,
        persistence_status=response.persistence_status,
        data_quality=quality,
        risk_score=result.risk_score,
        confidence_score=result.confidence_score,
        finding_ids=tuple(ref.finding_id for ref in response.references),
        evidence_ids=tuple(ref.evidence_id for ref in response.references if ref.evidence_id is not None),
        score_model_version=response.score_model_version,
        error_code=error,
    )


def execute_behavior_assessment(
    target: str,
    *,
    assessment_id: UUID | str,
    module_run_id: UUID | str | None = None,
) -> AssessmentModuleRun:
    """Run Behavior once for an orchestrator with a caller-owned assessment ID."""
    assessment_id = UUID(str(assessment_id))
    run_id = uuid4() if module_run_id is None else UUID(str(module_run_id))
    if run_id == assessment_id:
        raise ValueError("Behavior run and assessment IDs must be distinct")

    started_at = datetime.now(timezone.utc)
    try:
        response = execute_behavior(target, assessment_id=assessment_id)
    except Exception:
        # No validated response exists. Never publish exception text or guess IDs.
        return AssessmentModuleRun(
            assessment_id=assessment_id,
            module_run_id=run_id,
            module="behavior",
            execution_status="failed",
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            data_quality="insufficient",
            error_code="analysis_failed",
        )

    return build_behavior_module_run(
        response,
        assessment_id=assessment_id,
        module_run_id=run_id,
        started_at=started_at,
        completed_at=datetime.now(timezone.utc),
    )
