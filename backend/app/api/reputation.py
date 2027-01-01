"""Authenticated Reputation analysis and persisted history endpoints."""
import logging
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException

from app.api.deps import get_db, require_api_key
from app.api.errors import api_error
from app.core.config import get_settings
from app.database.client import get_supabase
from app.database.repositories import ReputationRepository
from app.schemas.reputation import (
    ReputationAnalyzeRequest, ReputationAnalyzeResponse, ReputationHistorySummary,
)
from app.services.reputation_analysis import run_reputation_analysis
from app.services.reputation_history import ReputationHistory
from modules.reputation.targets import InvalidTarget

log = logging.getLogger(__name__)


def _internal_error():
    return api_error(500, "internal_error", "Beklenmeyen bir hata oluştu.")


class ReputationRoute(APIRoute):
    """Sanitize errors outside the endpoint, including response serialization."""

    def get_route_handler(self):
        handle = super().get_route_handler()

        async def protected(request: Request) -> Response:
            try:
                return await handle(request)
            except RequestValidationError:
                # An extra field name in a validation location can itself be private.
                raise api_error(422, "validation_error", "İstek doğrulanamadı.") from None
            except HTTPException:
                # Preserve authentication responses and WWW-Authenticate.
                raise
            except Exception:
                raise _internal_error() from None

        return protected


router = APIRouter(
    prefix="/api/reputation",
    tags=["reputation"],
    dependencies=[Depends(require_api_key)],
    route_class=ReputationRoute,
)


@router.post(
    "/analyze",
    response_model=ReputationAnalyzeResponse,
    summary="Reputation analizi yap",
    responses={
        401: {"description": "API anahtarı eksik veya geçersiz"},
        422: {"description": "Geçersiz istek veya hedef"},
        500: {"description": "Dahili hata"},
        503: {"description": "Kimlik doğrulama yapılandırılmamış"},
    },
)
def analyze_reputation_target(body: ReputationAnalyzeRequest) -> ReputationAnalyzeResponse:
    target = body.target.get_secret_value()
    settings = get_settings()
    history = ReputationHistory(lambda: ReputationRepository(
        get_supabase(), history_key=settings.reputation_history_key,
    )) if settings.supabase_configured else None
    try:
        result = run_reputation_analysis(
            target, assessment_id=body.assessment_id, history=history,
        )
    except InvalidTarget:
        raise api_error(422, "invalid_target", "Geçersiz hedef.") from None
    except Exception:
        raise _internal_error() from None

    if history is not None:
        try:
            history.save(target, result)
            result = result.model_copy(update={"persistence_status": "saved"})
        except Exception:
            # A valid provider result remains useful even when storage is down.
            log.error("Reputation result persistence failed")
            result = result.model_copy(update={"persistence_status": "failed"})
    return result


@router.get(
    "/history",
    response_model=list[ReputationHistorySummary],
    summary="Reputation analiz geçmişini listele",
)
def list_reputation_history(
    response: Response,
    limit: int = Query(default=20, ge=1, le=100),
    target: str | None = Query(default=None, max_length=2048),
    client=Depends(get_db),
) -> list[ReputationHistorySummary]:
    response.headers["Cache-Control"] = "no-store"
    try:
        return ReputationRepository(client).list_summaries(limit, target)
    except InvalidTarget:
        raise api_error(422, "invalid_target", "Geçerli bir domain, IP veya HTTP(S) adresi girin.") from None
    except Exception as exc:  # noqa: BLE001 - DB errors are not exposed
        log.error("Reputation history query failed")
        raise api_error(503, "reputation_history_unavailable",
                        "Reputation geçmişi şu anda okunamıyor.") from exc


@router.get(
    "/analyses/{analysis_id}",
    response_model=ReputationAnalyzeResponse,
    summary="Reputation analiz ayrıntısını getir",
)
def get_reputation_analysis(
    analysis_id: UUID,
    response: Response,
    client=Depends(get_db),
) -> ReputationAnalyzeResponse:
    response.headers["Cache-Control"] = "no-store"
    try:
        item = ReputationRepository(client).get_detail(str(analysis_id))
    except Exception as exc:  # noqa: BLE001 - DB errors are not exposed
        log.error("Reputation analysis detail query failed")
        raise api_error(503, "reputation_history_unavailable",
                        "Reputation analizi şu anda okunamıyor.") from exc
    if item is None:
        raise api_error(404, "reputation_analysis_not_found", "Reputation analizi bulunamadı.")
    return item
