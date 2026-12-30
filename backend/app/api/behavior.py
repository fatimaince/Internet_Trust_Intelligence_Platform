"""Authenticated Behavior Analysis endpoint."""

import logging
from uuid import UUID

from fastapi import APIRouter, Depends

from app.api.deps import require_api_key
from app.api.errors import api_error
from app.database.behavior_repository import BehaviorRecordConflict, BehaviorResultRepository
from app.database.client import get_supabase
from app.database.repositories import EvidenceSourceRepository
from app.schemas.behavior import BehaviorAnalyzeRequest, BehaviorAnalyzeResponse
from app.services.behavior_analysis import run_behavior_analysis
from modules.behavior.analysis import BehaviorFeatureValidationError
from modules.behavior.privacy import public_data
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
        result = run_behavior_analysis(body.target, assessment_id=body.assessment_id)
    except (BehaviorNormalizationError, BehaviorFeatureValidationError, ValueError) as exc:
        raise api_error(422, "behavior_analysis_invalid", "Behavior girdisi doğrulanamadı.") from exc
    except Exception as exc:
        log.error("Behavior analizi başarısız oldu")
        raise api_error(
            500,
            "behavior_analysis_failed",
            "Behavior analizi sırasında beklenmeyen bir hata oluştu.",
        ) from exc

    try:
        client = get_supabase()
        source_id = None
        if result.normalized_data.get("status_code") is not None or result.normalized_data.get("redirect_chain"):
            source = EvidenceSourceRepository(client).get_by_code("http_observation")
            if not source:
                raise LookupError("HTTP observation source missing")
            source_id = UUID(str(source["id"]))
        record = BehaviorResultRepository(client).save_result(result, source_id=source_id)
    except BehaviorRecordConflict:
        result.persistence_status = "conflict"
        log.warning("Behavior kayıt kimliği çakıştı")
    except Exception:
        # Bağlantı, kaynak çözümleme ve kayıt doğrulama hataları analizi silmemeli.
        result.persistence_status = "failed"
        log.warning("Behavior kaydı doğrulanamadı")
    else:
        result.analysis_id = record.analysis_id
        result.persistence_status = "saved"
    return BehaviorAnalyzeResponse.model_validate(public_data(result.model_dump()))
