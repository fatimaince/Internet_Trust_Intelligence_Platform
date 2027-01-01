"""Authenticated, synchronous four-module assessments."""

from hashlib import sha256
import logging
from uuid import UUID
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response

from app.api.deps import get_app_settings, get_db, require_api_key
from app.api.errors import api_error
from app.core.config import Settings
from app.database.repositories import AssessmentAdmissionRepository, AssessmentRepository
from app.schemas.assessment import AssessmentCreateRequest, AssessmentDetail, AssessmentSummary
from app.services.orchestrator import execute_assessment
from modules.domain.targets import normalize_domain

router = APIRouter(prefix="/api/assessments", tags=["assessments"], dependencies=[Depends(require_api_key)])

# PostgreSQL admission RPC coordinates every worker/instance. Only fingerprints,
# normalized hostnames and assessment IDs are persisted, never submitted URLs.
_ADMISSION_LEASE_SECONDS = 3600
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
    key = str(body.idempotency_key) if body.idempotency_key is not None else None
    fingerprint = sha256(target.encode("utf-8")).hexdigest()
    admission = AssessmentAdmissionRepository(client)
    try:
        decision = admission.reserve(
            host,
            key,
            fingerprint,
            max_active=settings.max_concurrent_analyses,
            lease_seconds=_ADMISSION_LEASE_SECONDS,
        )
    except Exception as exc:  # noqa: BLE001 - do not expose DB/RPC details
        log.error("Assessment admission reservation failed")
        raise api_error(
            503, "assessment_admission_unavailable",
            "Değerlendirme şu anda başlatılamıyor.",
        ) from exc

    outcome = decision["outcome"]
    if outcome == "conflict":
        raise api_error(409, "idempotency_conflict", "Anahtar farklı bir hedef için kullanıldı.")
    if outcome == "active":
        raise api_error(409, "assessment_active", "Bu hedef için analiz zaten devam ediyor.")
    if outcome == "capacity":
        raise api_error(429, "capacity_exceeded", "Analiz kapasitesi dolu.", headers={"Retry-After": "30"})
    if outcome == "replay":
        try:
            previous = AssessmentRepository(client).get_detail(str(decision["assessment_id"]))
        except Exception as exc:  # noqa: BLE001
            log.error("Assessment idempotency replay lookup failed")
            raise api_error(503, "assessment_history_unavailable",
                            "Önceki değerlendirme sonucu şu anda okunamıyor.") from exc
        if previous is None:
            raise api_error(503, "assessment_history_unavailable",
                            "Önceki değerlendirme kaydı bulunamadı.")
        return previous

    reservation_id = str(decision["reservation_id"])
    try:
        detail = execute_assessment(host, target, settings)
        AssessmentRepository(client).save(detail, reservation_id=reservation_id)
        return detail
    except Exception as exc:  # noqa: BLE001 - avoid leaking URL, provider, or database details
        try:
            admission.release(reservation_id)
        except Exception:
            log.error("Assessment admission release failed")
        log.error("Assessment execution or final persistence failed")
        raise api_error(
            503, "assessment_storage_unavailable",
            "Değerlendirme tamamlandı ancak sonucu güvenli biçimde kaydedilemedi.",
        ) from exc
