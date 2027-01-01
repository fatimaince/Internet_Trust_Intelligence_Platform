import logging

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.deps import require_api_key
from app.api.errors import api_error, register_error_handlers
from app.api.assessments import router as assessments_router
from app.api.behavior import router as behavior_router
from app.api.infrastructure import router as infrastructure_router
from app.core.config import get_settings
from app.database.client import DatabaseNotConfiguredError, get_supabase
from app.database.health import check_database
from app.api.domain import router as domain_router
from app.api.reputation import router as reputation_router


def create_app() -> FastAPI:
    settings = get_settings()
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = FastAPI(
        title=settings.app_name, version="0.10.0",
        description="Internet Trust Intelligence — Infrastructure Analysis API. Kimlik doğrulama: `X-API-Key` başlığı. "
                    "Risk Score (altyapının risk düzeyi) ve Confidence Score (sonucun güvenilirliği) ayrı alanlardır.")
    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origin_list,
        allow_methods=["GET", "POST"], allow_headers=["Content-Type", "X-API-Key"])
    register_error_handlers(app)
    app.include_router(infrastructure_router)
    app.include_router(domain_router)
    app.include_router(behavior_router)
    app.include_router(assessments_router)
    app.include_router(reputation_router)

    @app.get("/health", tags=["system"])
    def health() -> dict:
        return {"status": "ok", "env": settings.app_env, "supabase_configured": settings.supabase_configured}

    @app.get("/health/db", tags=["system"], dependencies=[Depends(require_api_key)])
    def health_db() -> dict:
        try:
            client = get_supabase()
        except DatabaseNotConfiguredError as exc:
            raise api_error(503, "database_not_configured", str(exc))
        result = check_database(client)
        if not result["ok"]:
            raise api_error(503, "database_unhealthy", "Bazı tablolara erişilemiyor (migration eksik olabilir).",
                            details=result["tables"])
        return result

    return app


app = create_app()
