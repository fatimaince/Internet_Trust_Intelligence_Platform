"""Authenticated, synchronous four-module assessments."""

from hashlib import sha256
import logging
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response

from app.api.deps import get_app_settings, get_db, require_api_key
from app.api.errors import api_error
from app.core.config import Settings
from app.database.repositories import AssessmentRepository
from app.schemas.assessment import AssessmentCreateRequest, AssessmentDetail, AssessmentSummary
from app.services.orchestrator import execute_assessment
from modules.domain.targets import normalize_domain

router = APIRouter(prefix="/api/assessments", tags=["assessments"], dependencies=[Depends(require_api_key)])

# Process-local admission and short replay window. Never cache submitted URLs.
_lock = Lock()
_active: dict[str, UUID | None] = {}
_recent: dict[UUID, tuple[float, bytes, AssessmentDetail]] = {}
_REPLAY_SECONDS = 300
_MAX_REPLAYS = 256
log = logging.getLogger(__name__)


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


@router.get("", response_model=list[AssessmentSummary], summary="Son değerlendirmeleri listele")
def list_assessments(
    response: Response,
    limit: int = Query(default=20, ge=1, le=100),
    client=Depends(get_db),
) -> list[AssessmentSummary]:
    response.headers["Cache-Control"] = "no-store"
    try:
        return AssessmentRepository(client).list_summaries(limit)
    except Exception as exc:  # noqa: BLE001 - DB/şema ayrıntıları dışarı sızdırılmaz
        log.exception("Assessment geçmişi listelenemedi")
        raise api_error(503, "assessment_history_unavailable",
                        "Değerlendirme geçmişi şu anda okunamıyor.") from exc


@router.get("/{assessment_id}", response_model=AssessmentDetail, summary="Değerlendirme ayrıntısını getir")
def get_assessment(
    assessment_id: UUID,
    response: Response,
    client=Depends(get_db),
) -> AssessmentDetail:
    response.headers["Cache-Control"] = "no-store"
    try:
        detail = AssessmentRepository(client).get_detail(str(assessment_id))
    except Exception as exc:  # noqa: BLE001 - DB/şema ayrıntıları dışarı sızdırılmaz
        log.exception("Assessment ayrıntısı okunamadı")
        raise api_error(503, "assessment_history_unavailable",
                        "Değerlendirme ayrıntısı şu anda okunamıyor.") from exc
    if detail is None:
        raise api_error(404, "assessment_not_found", "Değerlendirme bulunamadı.")
    return detail


@router.post("", response_model=AssessmentDetail, summary="Dört modülü tek hedef için çalıştır")
def create_assessment(
    body: AssessmentCreateRequest, response: Response, settings: Settings = Depends(get_app_settings),
    client=Depends(get_db),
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
        try:
            AssessmentRepository(client).save(detail)
        except Exception as exc:  # noqa: BLE001 - RPC is transactional; do not claim an unsaved history row
            log.exception("Assessment sonucu kalıcı olarak kaydedilemedi")
            raise api_error(
                503, "assessment_storage_unavailable",
                "Analiz tamamlandı ancak sonucu kalıcı olarak kaydedilemedi.",
            ) from exc
        if key is not None:
            with _lock:
                if len(_recent) >= _MAX_REPLAYS:
                    del _recent[next(iter(_recent))]
                _recent[key] = (monotonic() + _REPLAY_SECONDS, fingerprint, detail)
        return detail
    finally:
        with _lock:
            del _active[host]
