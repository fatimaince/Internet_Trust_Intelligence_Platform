"""Execute one Behavior assessment from either the router or an orchestrator."""

import logging
from uuid import UUID

from app.database.behavior_repository import BehaviorRecordConflict, BehaviorResultRepository
from app.database.client import get_supabase
from app.database.repositories import EvidenceSourceRepository
from app.schemas.behavior import BehaviorAnalyzeResponse
from app.services.behavior_analysis import run_behavior_analysis
from modules.behavior.privacy import public_data

log = logging.getLogger("itintel.behavior")


def execute_behavior(
    target: str,
    *,
    assessment_id: UUID | str | None = None,
) -> BehaviorAnalyzeResponse:
    """Analyze once, attempt persistence once and return a sanitized response.

    Analysis exceptions propagate to the caller. Storage errors only affect
    persistence_status. A supplied assessment ID groups runs, not retries.
    """
    result = run_behavior_analysis(target, assessment_id=assessment_id)

    try:
        client = get_supabase()
        source_id = None
        observation = result.normalized_data
        if observation.get("status_code") is not None or observation.get("redirect_chain"):
            source = EvidenceSourceRepository(client).get_by_code("http_observation")
            if not source:
                raise LookupError("HTTP observation source missing")
            source_id = UUID(str(source["id"]))
        repository = BehaviorResultRepository(client)
        record = repository.save_result(result, source_id=source_id)
    except BehaviorRecordConflict:
        result.persistence_status = "conflict"
        log.warning("Behavior kayıt kimliği çakıştı")
    except Exception:
        # Bağlantı, kaynak çözümleme ve kayıt doğrulama hataları analizi silmemeli.
        result.persistence_status = "failed"
        log.warning("Behavior kaydı doğrulanamadı")
    else:
        result.analysis_id = record.analysis_id
        result.references = repository.references(record)
        result.persistence_status = "saved"
    return BehaviorAnalyzeResponse.model_validate(public_data(result.model_dump()))
