"""Authenticated, synchronous Reputation endpoint. No persistence."""
from fastapi import APIRouter, Depends, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException

from app.api.deps import require_api_key
from app.api.errors import api_error
from app.schemas.reputation import ReputationAnalyzeRequest, ReputationAnalyzeResponse
from app.services.reputation_analysis import run_reputation_analysis
from modules.reputation.targets import InvalidTarget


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
    try:
        return run_reputation_analysis(
            body.target.get_secret_value(), assessment_id=body.assessment_id,
        )
    except InvalidTarget:
        raise api_error(422, "invalid_target", "Geçersiz hedef.") from None
    except Exception:
        raise _internal_error() from None
