"""Authenticated, synchronous four-module assessments."""

from hashlib import sha256
import logging
from threading import Event, Thread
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
_ADMISSION_LEASE_SECONDS = 900
_ADMISSION_HEARTBEAT_SECONDS = 240
_ADMISSION_HEARTBEAT_RETRY_SECONDS = 30
log = logging.getLogger(__name__)


class _AssessmentLeaseHeartbeat:
    """Keep a PostgreSQL admission lease alive while the four modules execute."""

    def __init__(self, admission: AssessmentAdmissionRepository, reservation_id: str):
        self._admission = admission
        self._reservation_id = reservation_id
        self._stop_event = Event()
        self._lease_lost = Event()
        self._thread = Thread(
            target=self._run,
            name="assessment-lease-heartbeat",
            daemon=True,
        )

    @property
    def lease_lost(self) -> bool:
        return self._lease_lost.is_set()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread.is_alive():
            self._thread.join(timeout=2)

    def _run(self) -> None:
        while not self._stop_event.wait(_ADMISSION_HEARTBEAT_SECONDS):
            while not self._stop_event.is_set():
                try:
                    renewed = self._admission.renew(
                        self._reservation_id,
                        lease_seconds=_ADMISSION_LEASE_SECONDS,
                    )
                except Exception:
                    # Retry transient database failures before the 15-minute lease expires.
                    log.warning("Assessment admission heartbeat failed; retrying")
                    if self._stop_event.wait(_ADMISSION_HEARTBEAT_RETRY_SECONDS):
                        return
                    continue
                if not renewed:
                    self._lease_lost.set()
                    log.error("Assessment admission lease is no longer active")
                    return
                break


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
    heartbeat = _AssessmentLeaseHeartbeat(admission, reservation_id)
    try:
        heartbeat.start()
        try:
            detail = execute_assessment(host, target, settings)
        finally:
            heartbeat.stop()
        if heartbeat.lease_lost:
            try:
                admission.release(reservation_id)
            except Exception:
                log.error("Assessment admission release failed after lease loss")
            log.error("Assessment admission lease was lost; returning live module results without history")
            return detail.model_copy(update={"error_code": "storage_failed"})
    except Exception as exc:  # noqa: BLE001 - execution failure; do not expose private target/provider data
        try:
            admission.release(reservation_id)
        except Exception:
            log.error("Assessment admission release failed")
        log.exception("Assessment execution failed")
        raise api_error(
            503, "assessment_execution_unavailable",
            "Değerlendirme tamamlanamadı. Bir süre sonra yeniden deneyin.",
        ) from exc

    try:
        AssessmentRepository(client).save(detail, reservation_id=reservation_id)
    except Exception:  # noqa: BLE001 - module results are still useful to the caller
        try:
            admission.release(reservation_id)
        except Exception:
            log.error("Assessment admission release failed after snapshot persistence error")
        log.exception("Assessment snapshot could not be saved; returning live module results")
        # Keep the in-memory module output visible. It is deliberately not added to history.
        return detail.model_copy(update={"error_code": "storage_failed"})

    return detail
