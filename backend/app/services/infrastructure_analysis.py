"""Analiz yaşam döngüsü: istek kabulü (kapasite/yeniden kullanım) ve tam boru hattının çalıştırılması.
FastAPI'den bağımsızdır; API katmanı yalnızca bunları çağırır (test edilebilirlik)."""
from __future__ import annotations

import logging
from uuid import UUID

from modules.infrastructure.envelope_adapter import build_envelopes
from common.envelope import new_uuid
from app.database.collection_envelope_repository import CollectionEnvelopeRepository
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from app.database.collection_store import persist_collection
from app.database.evidence_store import save_evidence
from app.database.feature_store import save_features
from app.database.finding_store import save_findings
from app.database.repositories import AnalysisRepository
from app.database.score_store import save_scores
from modules.infrastructure.analyzers.config import AnalyzerConfig
from modules.infrastructure.analyzers.engine import analyze
from app.services.infrastructure_history import load_history
from modules.infrastructure.cleaners.pipeline import clean_collection
from modules.infrastructure.collectors.domain_input import normalize_domain
from modules.infrastructure.evidence.builder import build_evidence
from app.services.infrastructure_evidence_sources import ensure_sources
from modules.infrastructure.features.extractor import extract_features
from modules.infrastructure.scoring.config import ScoreConfig
from modules.infrastructure.scoring.engine import score_infrastructure

log = logging.getLogger("itintel.analysis")


class CapacityExceeded(Exception):
    """Aynı anda çalışan analiz sayısı sınırına ulaşıldı."""


@dataclass
class AnalysisRequest:
    row: dict
    reused: bool


def _now() -> datetime:
    return datetime.now(timezone.utc)


def request_analysis(client: Any, raw_domain: str, *, requested_by: str = "api", max_concurrent: int = 5,
                     reuse_minutes: int = 5, stale_minutes: int = 15, now=_now,
                     reuse_active: bool = True) -> AnalysisRequest:
    """Domain'i doğrular ve analiz kaydı oluşturur.

    reuse_active=True normal API isteklerinde aynı domain'in aktif analizini
    yeniden kullanır. Ortak assessment execution bunu kapatır; analyses tablosu
    assessment_id saklamadığı için farklı assessment'lar arasında kayıt paylaşılmaz.
    """
    domain = normalize_domain(raw_domain)
    repo = AnalysisRepository(client)
    t = now()
    active = repo.list_active(module="infrastructure", since=t - timedelta(minutes=stale_minutes))
    reusable = [r for r in active if r["domain"] == domain and
                (_ts(r) or t) >= t - timedelta(minutes=reuse_minutes)]
    if reuse_active and reusable:
        return AnalysisRequest(reusable[0], reused=True)
    if len(active) >= max_concurrent:
        raise CapacityExceeded(f"Aktif analiz sayısı sınıra ulaştı ({max_concurrent}).")
    return AnalysisRequest(repo.create(domain, requested_by=requested_by, module="infrastructure"), reused=False)


def _ts(row: dict):
    from app.database.repositories import parse_ts
    return parse_ts(row.get("created_at"))


def run_analysis(client: Any, collector: Any, analysis_id: str, domain: str, *, assessment_id: str | UUID | None = None,
                 history_limit: int = 5, analyzer_config: AnalyzerConfig | None = None,
                 score_config: ScoreConfig | None = None) -> tuple[str, ...]:
    """Tam boru hattını çalıştırır.

    analysis_id Infrastructure veritabanı kaydının kimliğidir. assessment_id
    ortak değerlendirme kimliğidir ve hiçbir zaman bu yerel kimlikle karıştırılmaz.
    Merkezi orchestrator kimlik vermezse bağımsız bir UUID üretilir.

    Arka plan görevi davranışını korumak için hataları dışarı fırlatmaz; analizi
    failed olarak işaretler ve hata öncesinde başarıyla kaydedilmiş collection
    kimliklerini döndürür. Hiç envelope kaydedilmediyse tuple boştur.
    """
    repo = AnalysisRepository(client)
    collection_ids: list[str] = []
    try:
        local_analysis_id = str(UUID(str(analysis_id)))
        if assessment_id is not None:
            resolved_assessment_id = str(UUID(str(assessment_id)))
            if resolved_assessment_id == local_analysis_id:
                raise ValueError("assessment_id and analysis_id must be distinct")
        else:
            resolved_assessment_id = new_uuid()
            while resolved_assessment_id == local_analysis_id:
                resolved_assessment_id = new_uuid()

        existing = repo.get(analysis_id)
        if existing and existing.get("module") not in (None, "infrastructure"):
            log.warning("Infrastructure dışı analiz çalıştırılmadı (analysis_id=%s)", analysis_id)
            return ()
        repo.mark_running(analysis_id)
        ensure_sources(client)

        history = None
        try:
            history = load_history(client, domain, exclude_analysis_id=analysis_id, limit=history_limit)
        except Exception:  # noqa: BLE001
            log.exception("Geçmiş analizler okunamadı (analysis_id=%s)", analysis_id)

        cleaned = clean_collection(collector.collect(domain))
        features = extract_features(cleaned)
        analysis = analyze(cleaned, features, analyzer_config, history=history)
        scores = score_infrastructure(cleaned, features, analysis, score_config)
        evidence = build_evidence(cleaned, analysis)

        persist_collection(client, analysis_id, cleaned)
        envelopes = build_envelopes(cleaned, resolved_assessment_id)
        saved_envelopes = CollectionEnvelopeRepository(client).save_many(envelopes)
        collection_ids.extend(item.collection_id for item in saved_envelopes)

        save_features(client, analysis_id, features)
        finding_rows = save_findings(client, analysis_id, analysis)
        save_evidence(client, analysis_id, evidence, finding_rows)
        save_scores(client, analysis_id, scores)

        if cleaned.dns_status == "error":
            repo.mark_failed(analysis_id, "DNS çözümlemesi başarısız oldu; elde edilen kısmi sonuçlar kaydedildi.")
            return tuple(collection_ids)
        repo.update(analysis_id, status="completed", completed_at=_now().isoformat())
        return tuple(collection_ids)
    except Exception as exc:  # noqa: BLE001
        log.exception("Analiz başarısız (analysis_id=%s, domain=%s)", analysis_id, domain)
        try:
            repo.mark_failed(analysis_id, f"Analiz sırasında beklenmeyen hata ({type(exc).__name__}). Ayrıntı için sunucu günlüklerine bakın.")
        except Exception:  # noqa: BLE001
            log.exception("Analiz durumu 'failed' olarak işaretlenemedi (analysis_id=%s)", analysis_id)
        return tuple(collection_ids)
