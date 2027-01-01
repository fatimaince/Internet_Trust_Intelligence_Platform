"""Authenticated, synchronous four-module assessments."""

from hashlib import sha256
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from fastapi import APIRouter, Depends, Response

from app.api.deps import get_app_settings, require_api_key
from app.api.errors import api_error
from app.core.config import Settings
from app.schemas.assessment import AssessmentCreateRequest, AssessmentDetail
from app.services.orchestrator import execute_assessment
from modules.domain.targets import normalize_domain

router = APIRouter(prefix="/api/assessments", tags=["assessments"], dependencies=[Depends(require_api_key)])

# Process-local admission and short replay window. Never cache submitted URLs.
_lock = Lock()
_active: dict[str, UUID | None] = {}
_recent: dict[UUID, tuple[float, bytes, AssessmentDetail]] = {}
_REPLAY_SECONDS = 300
_MAX_REPLAYS = 256


def _target(value: str) -> tuple[str, str]:
    value = value.strip()
    host = normalize_domain(value)
    if "://" not in value:
        if any(c in value for c in "/:?#"):
            raise ValueError("Expected a bare domain")
        return host, host
    parts = urlsplit(value)
    if parts.port not in (None, 443 if parts.scheme == "https" else 80):
        raise ValueError("Unsupported port")
    return host, urlunsplit((parts.scheme, host, parts.path, parts.query, ""))


@router.post("", response_model=AssessmentDetail, summary="Dört modülü tek hedef için çalıştır")
def create_assessment(
    body: AssessmentCreateRequest, response: Response, settings: Settings = Depends(get_app_settings),
) -> AssessmentDetail:
    try:
        host, target = _target(body.target.get_secret_value())
    except ValueError:
        raise api_error(422, "invalid_target", "Geçerli bir domain veya HTTP(S) adresi girin.") from None

    response.headers["Cache-Control"] = "no-store"
    key = body.idempotency_key
    fingerprint = sha256(target.encode()).digest()
    with _lock:
        now = monotonic()
        for expired in [k for k, (end, _, _) in _recent.items() if end <= now]:
            del _recent[expired]
        if key is not None and key in _recent:
            _, previous, detail = _recent[key]
            if previous != fingerprint:
                raise api_error(409, "idempotency_conflict", "Anahtar farklı bir hedef için kullanıldı.")
            return detail
        if host in _active or (key is not None and key in _active.values()):
            raise api_error(409, "assessment_active", "Analiz devam ediyor.")
        if len(_active) >= settings.max_concurrent_analyses:
            raise api_error(429, "capacity_exceeded", "Analiz kapasitesi dolu.", headers={"Retry-After": "30"})
        _active[host] = key

    try:
        detail = execute_assessment(host, target, settings)
        if key is not None:
            with _lock:
                if len(_recent) >= _MAX_REPLAYS:
                    del _recent[next(iter(_recent))]
                _recent[key] = (monotonic() + _REPLAY_SECONDS, fingerprint, detail)
        return detail
    finally:
        with _lock:
            del _active[host]
