"""Authenticated Behavior Analysis endpoint."""

import logging

from fastapi import APIRouter, Depends

from app.api.deps import require_api_key
from app.api.errors import api_error
from app.schemas.behavior import BehaviorAnalyzeRequest, BehaviorAnalyzeResponse
from app.services.behavior_analysis import run_behavior_analysis
from modules.behavior.analysis import BehaviorFeatureValidationError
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
        "Modül risk veya confidence skoru uydurmaz. Ortak orchestrator varsa "
        "aynı assessment_id istek gövdesinden verilebilir."
    ),
)
def analyze_behavior_target(body: BehaviorAnalyzeRequest) -> BehaviorAnalyzeResponse:
    try:
        return run_behavior_analysis(body.target, assessment_id=body.assessment_id)
    except (BehaviorNormalizationError, BehaviorFeatureValidationError, ValueError) as exc:
        raise api_error(422, "behavior_analysis_invalid", str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - log details server-side, never expose them
        log.exception("Behavior analizi başarısız oldu")
        raise api_error(
            500,
            "behavior_analysis_failed",
            "Behavior analizi sırasında beklenmeyen bir hata oluştu.",
        ) from exc
