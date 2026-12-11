from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings
from app.database.client import DatabaseNotConfiguredError, get_supabase
from app.database.health import check_database


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title=settings.app_name, version="0.2.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/health", tags=["system"])
    def health() -> dict:
        return {
            "status": "ok",
            "env": settings.app_env,
            "supabase_configured": settings.supabase_configured,
        }

    @app.get("/health/db", tags=["system"])
    def health_db() -> dict:
        try:
            client = get_supabase()
        except DatabaseNotConfiguredError as exc:
            raise HTTPException(status_code=503, detail=str(exc))
        result = check_database(client)
        if not result["ok"]:
            raise HTTPException(status_code=503, detail=result)
        return result

    return app


app = create_app()
