"""Infrastructure Analysis REST endpoint'leri."""
from typing import Literal, Optional
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Response

from app.api.deps import get_app_settings, get_collector, get_db, require_api_key
from app.api.errors import api_error
from app.core.config import Settings
from app.services import infrastructure_read as rs
from app.services.infrastructure_analysis import CapacityExceeded, request_analysis, run_analysis
from modules.infrastructure.analyzers.config import AnalyzerConfig
from modules.infrastructure.collectors.domain_input import normalize_domain
from modules.infrastructure.collectors.errors import InvalidDomainError
from app.schemas.infrastructure import (
    AnalysisView, AnalyzeAccepted, AnalyzeRequest, ErrorResponse, EvidenceResponse, FindingView, NetworkIp,
)
from app.schemas.integration import ModuleResult

Severity = Literal["info", "low", "medium", "high", "critical"]
Category = Literal["data_quality", "characteristic", "indicator", "anomaly"]
Source = Literal["dns", "team_cymru_dns", "analysis_history"]

_ERRORS = {401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}, 422: {"model": ErrorResponse}}

router = APIRouter(prefix="/api/infrastructure", tags=["infrastructure"], dependencies=[Depends(require_api_key)])


def get_finished_analysis(analysis_id: UUID, client=Depends(get_db)) -> dict:
    """Alt kaynaklar (findings/evidence/network/module-result) için: analiz var ve bitmiş olmalı."""
    row = rs.get_analysis_row(client, str(analysis_id))
    if row is None:
        raise api_error(404, "analysis_not_found", "Analiz bulunamadı.")
    if row["status"] in rs.IN_PROGRESS:
        raise api_error(409, "analysis_not_ready", "Analiz henüz tamamlanmadı; durumu GET /analyses/{id} ile sorgulayın.",
                        headers={"Retry-After": "2"})
    return row


@router.post("/analyze", response_model=AnalyzeAccepted, status_code=202, responses={**_ERRORS, 429: {"model": ErrorResponse}},
             summary="Domain analizi başlat (asenkron)")
def analyze_domain(body: AnalyzeRequest, background: BackgroundTasks, response: Response, client=Depends(get_db),
                   collector=Depends(get_collector), settings: Settings = Depends(get_app_settings)):
    """Analizi arka planda başlatır ve `202` döner. Sonucu `GET /analyses/{id}` ile `status = completed|failed` olana kadar sorgulayın.
    Aynı domain için aktif bir analiz varsa yenisi başlatılmaz (`reused: true`)."""
    try:
        req = request_analysis(client, body.domain, max_concurrent=settings.max_concurrent_analyses,
                               reuse_minutes=settings.inflight_reuse_minutes, stale_minutes=settings.analysis_stale_minutes)
    except InvalidDomainError as exc:
        raise api_error(422, "invalid_domain", str(exc))
    except CapacityExceeded:
        raise api_error(429, "too_many_active_analyses", "Çok sayıda aktif analiz var; lütfen biraz sonra tekrar deneyin.",
                        headers={"Retry-After": "30"})
    row = req.row
    if not req.reused:
        background.add_task(run_analysis, client, collector, row["id"], row["domain"],
                            history_limit=AnalyzerConfig().history_limit)
    links = rs.analysis_summary(row)["links"]
    response.headers["Location"] = links["self"]
    return {"analysis_id": row["id"], "domain": row["domain"], "status": row["status"], "reused": req.reused, "links": links}


@router.get("/analyses", response_model=list[AnalysisView], response_model_exclude_unset=True, responses=_ERRORS,
            summary="Analiz geçmişi")
def list_analyses(domain: Optional[str] = Query(None, max_length=300, description="Domain'e göre filtrele"),
                  limit: int = Query(20, ge=1, le=100), client=Depends(get_db)):
    d = None
    if domain:
        try:
            d = normalize_domain(domain)
        except InvalidDomainError as exc:
            raise api_error(422, "invalid_domain", str(exc))
    return rs.list_analyses(client, d, limit)


@router.get("/analyses/{analysis_id}", response_model=AnalysisView, response_model_exclude_unset=True, responses=_ERRORS,
            summary="Analiz durumu ve skorlar")
def get_analysis(analysis_id: UUID, include: Optional[str] = Query(None, description="Virgülle: breakdown, features"),
                 client=Depends(get_db)):
    parts = tuple(p.strip() for p in (include or "").split(",") if p.strip())
    bad = [p for p in parts if p not in rs.INCLUDE_OPTIONS]
    if bad:
        raise api_error(422, "invalid_include", f"Geçersiz include değeri: {bad}. Geçerli: {list(rs.INCLUDE_OPTIONS)}")
    view = rs.get_analysis_view(client, str(analysis_id), parts)
    if view is None:
        raise api_error(404, "analysis_not_found", "Analiz bulunamadı.")
    return view


@router.get("/analyses/{analysis_id}/findings", response_model=list[FindingView], responses={**_ERRORS, 409: {"model": ErrorResponse}},
            summary="Bulgular")
def get_findings(severity: Optional[Severity] = None, category: Optional[Category] = None,
                 anomalies_only: bool = False, row: dict = Depends(get_finished_analysis), client=Depends(get_db)):
    return rs.get_findings(client, row["id"], severity=severity, category=category, anomalies_only=anomalies_only)


@router.get("/analyses/{analysis_id}/evidence", response_model=EvidenceResponse, responses={**_ERRORS, 409: {"model": ErrorResponse}},
            summary="Kanıtlar ve kaynak kullanım özeti")
def get_evidence(finding_id: Optional[UUID] = None, source: Optional[Source] = None,
                 row: dict = Depends(get_finished_analysis), client=Depends(get_db)):
    return rs.get_evidence(client, row["id"], finding_id=str(finding_id) if finding_id else None, source=source)


@router.get("/analyses/{analysis_id}/network", response_model=list[NetworkIp], responses={**_ERRORS, 409: {"model": ErrorResponse}},
            summary="IP/ASN bilgileri")
def get_network(row: dict = Depends(get_finished_analysis), client=Depends(get_db)):
    return rs.get_network(client, row["id"])


@router.get("/analyses/{analysis_id}/module-result", response_model=ModuleResult,
            responses={**_ERRORS, 409: {"model": ErrorResponse}}, summary="Ortak sistem sözleşmesi biçiminde sonuç")
def get_module_result(row: dict = Depends(get_finished_analysis), client=Depends(get_db)):
    """Trust Engine/ortak API'nin tüketeceği `ModuleResult` (risk_score ve confidence_score ayrı alanlardır)."""
    return rs.get_module_result(client, row)
