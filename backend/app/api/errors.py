"""Tutarlı hata zarfı: {"error": {"code", "message", "details?"}}. İç hata ayrıntıları istemciye sızdırılmaz."""
import logging
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("itintel.api")


def api_error(status_code: int, code: str, message: str, *, headers: Optional[dict] = None,
              details: Any = None) -> HTTPException:
    detail: dict = {"code": code, "message": message}
    if details is not None:
        detail["details"] = details
    return HTTPException(status_code=status_code, detail=detail, headers=headers)


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(StarletteHTTPException)
    async def _http(request, exc: StarletteHTTPException):
        detail = exc.detail
        if isinstance(detail, dict) and "code" in detail and "message" in detail:
            body = {"error": detail}
        else:
            body = {"error": {"code": f"http_{exc.status_code}", "message": str(detail)}}
        return JSONResponse(body, status_code=exc.status_code, headers=getattr(exc, "headers", None))

    @app.exception_handler(RequestValidationError)
    async def _validation(request, exc: RequestValidationError):
        details = [{"loc": [str(x) for x in e.get("loc", [])], "message": e.get("msg"), "type": e.get("type")}
                   for e in exc.errors()]
        return JSONResponse({"error": {"code": "validation_error", "message": "İstek doğrulanamadı.",
                                       "details": details}}, status_code=422)

    @app.exception_handler(Exception)
    async def _unhandled(request, exc: Exception):
        log.exception("Beklenmeyen hata: %s %s", request.method, request.url.path)
        return JSONResponse({"error": {"code": "internal_error", "message": "Beklenmeyen bir hata oluştu."}},
                            status_code=500)
