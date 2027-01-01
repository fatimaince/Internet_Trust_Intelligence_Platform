
"""Domain analiz iş akışını yönetir."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from app.database.repositories import AnalysisRepository
from common.envelope import CollectionStatus
from app.services.domain.domain_anomaly_evidence import (
    build_anomaly_evidence,
)
from app.services.domain.domain_evidence_sources import (
    ensure_domain_sources,
)
from app.services.domain.domain_persistence import (
    save_domain_evidence,
    save_domain_findings,
)
from modules.domain.analyzers import analyze_domain_features
from modules.domain.anomaly import detect_domain_anomalies
from modules.domain.cleaner import clean_domain_raw_data
from modules.domain.evidence import build_evidence
from modules.domain.feature_engineering import engineer_domain_features
from modules.domain.targets import parse_target


logger = logging.getLogger(__name__)

_REQUEST_LOCK = threading.Lock()
_ANALYSIS_LOCKS_GUARD = threading.Lock()
_ANALYSIS_LOCKS: dict[str, threading.Lock] = {}


class CapacityExceeded(RuntimeError):
    """Etkin analiz kapasitesi dolduğunda yükseltilir."""


class AnalysisStateError(RuntimeError):
    """Analiz durumu işleme uygun olmadığında yükseltilir."""


@dataclass(frozen=True, slots=True)
class AnalysisRequest:
    """Oluşturulan veya yeniden kullanılan analiz isteğini temsil eder."""

    analysis_id: str
    domain: str
    reused: bool = False


def _get_analysis_lock(analysis_id: str) -> threading.Lock:
    """Analiz kimliği için süreç içi kilit döndürür."""

    with _ANALYSIS_LOCKS_GUARD:
        lock = _ANALYSIS_LOCKS.get(analysis_id)

        if lock is None:
            lock = threading.Lock()
            _ANALYSIS_LOCKS[analysis_id] = lock

        return lock


def _confidence_score(
    analysis_result: dict,
) -> float | None:
    """Kaynak kapsamını 0-100 aralığında gösterge olarak döndürür."""

    coverage = analysis_result.get("source_coverage")

    if not isinstance(coverage, dict):
        return None

    score = coverage.get("score")

    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not 0 <= score <= 1
    ):
        return None

    return round(score * 100, 2)


def _risk_values(
    analysis_result: dict,
    collection_status: str,
) -> tuple[float | None, str | None, str]:
    """Risk alanlarını veritabanına kaydetmeden önce doğrular."""

    score = analysis_result.get("risk_score")
    level = analysis_result.get("risk_level")
    status = analysis_result.get("risk_assessment_status")

    if score is not None:
        if (
            isinstance(score, bool)
            or not isinstance(score, (int, float))
            or not 0 <= score <= 100
        ):
            raise ValueError("Analyzer risk puanı geçersiz.")

    if score is None:
        return None, None, "not_assessable"

    if not isinstance(level, str) or not level.strip():
        raise ValueError("Analyzer risk seviyesi geçersiz.")

    if status not in {"assessed", "partial", "not_assessable"}:
        raise ValueError("Analyzer değerlendirme durumu geçersiz.")

    if collection_status == "partial" and status == "assessed":
        status = "partial"

    return score, level, status


def _validate_collection(
    result: Any,
    assessment_id: str,
    domain: str,
) -> dict:
    """Collector çıktısının beklenen envelope yapısını doğrular."""

    if not isinstance(result, dict):
        raise ValueError("Collector sonucu sözlük olmalıdır.")

    envelope = result.get("envelope")

    if not isinstance(envelope, dict):
        raise ValueError("Collector envelope verisi bulunamadı.")

    try:
        envelope_id = str(
            UUID(str(envelope.get("assessment_id")))
        )
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(
            "Collector assessment_id geçersiz."
        ) from exc

    if envelope_id != assessment_id:
        raise ValueError(
            "Collector assessment_id beklenen kimlikle eşleşmiyor."
        )

    if envelope.get("module") != "domain":
        raise ValueError("Collector modül bilgisi geçersiz.")

    if envelope.get("target") != domain:
        raise ValueError("Collector hedef domain bilgisi eşleşmiyor.")

    if envelope.get("collection_status") not in {
        "success",
        "partial",
        "failed",
    }:
        raise ValueError("Collector durumu geçersiz.")

    if not isinstance(envelope.get("raw_data"), dict):
        raise ValueError("Collector ham verisi geçersiz.")

    if not isinstance(envelope.get("sources"), list):
        raise ValueError("Collector kaynak listesi geçersiz.")

    return result


def request_analysis(
    client: Any,
    target: str,
    max_active: int = 10,
    reuse_minutes: int = 15,
) -> AnalysisRequest:
    """Analiz oluşturur veya aynı domain için etkin analizi yeniden kullanır."""

    if isinstance(max_active, bool) or not isinstance(max_active, int):
        raise ValueError("max_active tam sayı olmalıdır.")

    if max_active < 1:
        raise ValueError("max_active en az 1 olmalıdır.")

    if isinstance(reuse_minutes, bool) or not isinstance(reuse_minutes, int):
        raise ValueError("reuse_minutes tam sayı olmalıdır.")

    if reuse_minutes < 0:
        raise ValueError("reuse_minutes negatif olamaz.")

    parsed = parse_target(target)
    repository = AnalysisRepository(client)

    # Bu kilit yalnızca aynı Python sürecindeki istekleri eşgüdümler.
    with _REQUEST_LOCK:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(minutes=reuse_minutes)

        active_for_domain = repository.list_active(
            domain=parsed.hostname,
            module="domain",
            since=cutoff,
        )

        if active_for_domain:
            latest = active_for_domain[0]

            return AnalysisRequest(
                analysis_id=str(latest["id"]),
                domain=parsed.hostname,
                reused=True,
            )

        all_active = repository.list_active(
            module="domain",
            since=now - timedelta(minutes=60),
        )

        if len(all_active) >= max_active:
            raise CapacityExceeded(
                "Etkin Domain analiz kapasitesi dolu."
            )

        created = repository.create(parsed.hostname, module="domain")

        if not isinstance(created, dict) or not created.get("id"):
            raise AnalysisStateError(
                "Analiz kaydı oluşturulamadı."
            )

        try:
            analysis_id = str(UUID(str(created["id"])))
        except (ValueError, TypeError, AttributeError) as exc:
            raise AnalysisStateError(
                "Veritabanı geçerli bir analiz kimliği döndürmedi."
            ) from exc

        return AnalysisRequest(
            analysis_id=analysis_id,
            domain=parsed.hostname,
        )


@dataclass(frozen=True, slots=True)
class DomainCollection:
    collection_id: UUID
    status: CollectionStatus


def run_analysis(
    client: Any,
    collector: Any,
    analysis_id: str,
    *,
    assessment_id: UUID | None = None,
) -> DomainCollection | None:
    """Standalone runs retain their local ID. Shared runs return only collection metadata."""

    try:
        analysis_id = str(UUID(str(analysis_id)))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(
            "analysis_id geçerli bir UUID olmalıdır."
        ) from exc

    parent = str(assessment_id) if assessment_id is not None else analysis_id
    if assessment_id is not None and parent == analysis_id:
        raise ValueError("Assessment and analysis IDs must be distinct")
    collection = None
    lock = _get_analysis_lock(analysis_id)

    if not lock.acquire(blocking=False):
        logger.info(
            "Analiz zaten çalışıyor: %s",
            analysis_id,
        )
        return

    repository = AnalysisRepository(client)

    try:
        analysis = repository.get(analysis_id)

        if not analysis:
            raise AnalysisStateError(
                "Analiz kaydı bulunamadı."
            )

        # Null module is accepted only for an already-running legacy background job.
        # New Domain requests are always tagged at creation time.
        if analysis.get("module") not in (None, "domain"):
            logger.warning("Domain dışı analiz çalıştırılmadı: %s", analysis_id)
            return

        if analysis.get("status") != "pending":
            logger.info(
                "Analiz çalıştırılmadı. Durum: %s, kimlik: %s",
                analysis.get("status"),
                analysis_id,
            )
            return

        domain = analysis.get("domain")

        if not isinstance(domain, str) or not domain.strip():
            raise AnalysisStateError(
                "Analiz domain bilgisi geçersiz."
            )

        running = repository.mark_running(analysis_id)

        if not running:
            raise AnalysisStateError(
                "Analiz running durumuna geçirilemedi."
            )

        collection_result = collector.collect(
            domain,
            assessment_id=parent,
        )

        collection_result = _validate_collection(
            collection_result,
            parent,
            domain,
        )

        envelope = collection_result["envelope"]
        collection_status = envelope["collection_status"]

        if assessment_id is not None:
            collection = DomainCollection(UUID(str(envelope["collection_id"])), collection_status)

        if collection_status == "failed":
            raise RuntimeError(
                "Domain veri toplama işlemi başarısız oldu."
            )

        cleaned_data = clean_domain_raw_data(
            envelope["raw_data"]
        )

        target = parse_target(domain)

        feature_result = engineer_domain_features(
            cleaned_data=cleaned_data,
            target=target,
            collection_result=collection_result,
        )

        if not isinstance(feature_result, dict):
            raise ValueError(
                "Feature engineering geçerli sonuç döndürmedi."
            )

        analysis_result = analyze_domain_features(feature_result)
        anomaly_result = detect_domain_anomalies(feature_result)

        if not isinstance(analysis_result, dict):
            raise ValueError("Analyzer sonucu geçersiz.")

        if not isinstance(anomaly_result, dict):
            raise ValueError("Anomali sonucu geçersiz.")

        evidence_records = build_evidence(
            collection_result=collection_result,
            findings=analysis_result.get("findings", []),
        )

        evidence_records = list(evidence_records) + build_anomaly_evidence(
            collection_result,
            anomaly_result.get("anomalies", []),
        )

        source_ids = ensure_domain_sources(client)

        finding_ids = save_domain_findings(
            client=client,
            analysis_id=analysis_id,
            analysis_result=analysis_result,
            anomaly_result=anomaly_result,
        )

        save_domain_evidence(
            client=client,
            analysis_id=analysis_id,
            evidence_records=evidence_records,
            finding_ids=finding_ids,
            source_ids=source_ids,
        )

        risk_score, risk_level, assessment_status = _risk_values(
            analysis_result,
            collection_status,
        )

        confidence_score = _confidence_score(analysis_result)

        certificates = (
            collection_result.get("certificate_transparency") or {}
        ).get("certificates") or []

        data_quality = {
            # Arayüzde gösterilen toplanan veri; CT listesi sınırlandırılır.
            "collected": {
                **envelope["raw_data"],
                "certificates": certificates[:20],
            },
            "summary": analysis_result.get("summary"),
            "collection_status": collection_status,
            "collection_warnings": collection_result.get(
                "warnings",
                {},
            ),
            "data_quality_issues": analysis_result.get(
                "data_quality_issues",
                [],
            ),
            "validation_warnings": analysis_result.get(
                "validation_warnings",
                [],
            ),
            "anomaly_summary": anomaly_result.get("summary"),
            "anomaly_score": anomaly_result.get("anomaly_score"),
            "source_coverage": analysis_result.get(
                "source_coverage",
                {},
            ),
            "analyzer_version": analysis_result.get(
                "analyzer_version"
            ),
            "feature_version": analysis_result.get(
                "feature_version"
            ),
            "detector_version": anomaly_result.get(
                "detector_version"
            ),
        }

        updated = repository.update(
            analysis_id,
            status="completed",
            risk_score=risk_score,
            risk_level=risk_level,
            confidence_score=confidence_score,
            confidence_level=analysis_result.get(
                "analysis_confidence"
            ),
            assessment_status=assessment_status,
            score_model_version=analysis_result.get(
                "risk_model_version"
            ),
            score_breakdown=analysis_result.get(
                "score_breakdown",
                {},
            ),
            data_quality=data_quality,
            error_message=None,
            completed_at=datetime.now(timezone.utc).isoformat(),
        )

        if not updated:
            raise AnalysisStateError(
                "Analiz tamamlanma durumu kaydedilemedi."
            )

        logger.info(
            "Domain analizi tamamlandı: %s",
            analysis_id,
        )

    except Exception as exc:
        logger.exception(
            "Domain analizi başarısız oldu. analysis_id=%s",
            analysis_id,
        )

        try:
            failed = repository.mark_failed(
                analysis_id,
                f"{type(exc).__name__}: {exc}",
            )

            if not failed:
                logger.error(
                    "Analiz failed durumuna geçirilemedi: %s",
                    analysis_id,
                )

        except Exception:
            logger.exception(
                "Analiz hata durumu kaydedilemedi: %s",
                analysis_id,
            )

    finally:
        lock.release()
    return collection


__all__ = [
    "AnalysisRequest",
    "AnalysisStateError",
    "CapacityExceeded",
    "request_analysis",
    "run_analysis",
]
