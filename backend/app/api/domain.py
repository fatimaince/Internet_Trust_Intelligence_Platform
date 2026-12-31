
"""Domain analiz REST API uç noktaları."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Response

from app.api.deps import (
    get_app_settings,
    get_db,
    get_domain_collector,
    require_api_key,
)
from app.api.errors import api_error
from app.core.config import Settings
from app.database.repositories import (
    AnalysisRepository,
    EvidenceSourceRepository,
)
from app.schemas.domain import (
    DomainAnalysisView,
    DomainAnalyzeAccepted,
    DomainAnalyzeRequest,
    DomainEvidenceResponse,
    DomainFindingView,
    DomainModuleResult,
)
from app.schemas.integration import EvidenceItem, Finding
from app.services.domain.domain_analysis import (
    CapacityExceeded,
    request_analysis,
    run_analysis,
)
from app.services.domain import domain_read as rs
from modules.domain.targets import InvalidDomainError, parse_target


Severity = Literal["info", "low", "medium", "high", "critical"]
Category = Literal[
    "data_quality",
    "characteristic",
    "indicator",
    "anomaly",
]

_ERRORS = {
    401: {"description": "Kimlik doğrulama başarısız."},
    404: {"description": "Analiz bulunamadı."},
    422: {"description": "İstek doğrulanamadı."},
}

router = APIRouter(
    prefix="/api/domain",
    tags=["domain"],
    dependencies=[Depends(require_api_key)],
)


def _analysis_links(analysis_id: str) -> dict[str, str]:
    """Analiz kaynaklarına ait göreli API bağlantılarını üretir."""

    base = f"/api/domain/analyses/{analysis_id}"

    return {
        "self": base,
        "findings": f"{base}/findings",
        "evidence": f"{base}/evidence",
        "module_result": f"{base}/module-result",
    }


def _analysis_view(row: dict, include: set[str] | None = None) -> dict:
    """Veritabanı kaydını Domain API yanıt şemasına dönüştürür."""

    summary = rs.get_analysis_view(row, include=include)
    quality = summary.get("data_quality") or {}

    risk_level = summary.get("risk_level")
    if risk_level not in {"low", "medium", "high", "critical"}:
        risk_level = None

    confidence_level = summary.get("confidence_level")
    if confidence_level not in {"low", "medium", "high"}:
        confidence_level = None

    result = {
        "id": summary.get("id"),
        "domain": summary.get("domain"),
        "status": summary.get("status"),
        "created_at": summary.get("created_at"),
        "started_at": summary.get("started_at"),
        "completed_at": summary.get("completed_at"),
        "error_message": summary.get("error_message"),
        "risk": {
            "score": summary.get("risk_score"),
            "level": risk_level,
            "assessment_status": summary.get("assessment_status"),
        },
        "confidence": {
            "score": summary.get("confidence_score"),
            "level": confidence_level,
        },
        "score_model_version": row.get("score_model_version"),
        "summary": quality.get("summary"),
        "data_quality": quality,
        "links": _analysis_links(str(summary.get("id"))),
    }

    if "breakdown" in (include or set()):
        result["score_breakdown"] = quality.get(
            "score_breakdown",
            {},
        )

    return result


def get_finished_analysis(
    analysis_id: UUID,
    client=Depends(get_db),
) -> dict:
    """Alt kaynak uç noktaları için tamamlanmış analiz kaydını döndürür."""

    row = AnalysisRepository(client).get_for_module(str(analysis_id), "domain")

    if row is None:
        raise api_error(
            404,
            "analysis_not_found",
            "Analiz bulunamadı.",
        )

    if row.get("status") in rs.IN_PROGRESS_STATUSES:
        raise api_error(
            409,
            "analysis_not_ready",
            "Analiz henüz tamamlanmadı.",
            headers={"Retry-After": "2"},
        )

    return row


@router.post(
    "/analyze",
    response_model=DomainAnalyzeAccepted,
    status_code=202,
    responses={
        **_ERRORS,
        429: {"description": "Analiz kapasitesi dolu."},
    },
    summary="Domain analizi başlat",
)
def analyze_domain(
    body: DomainAnalyzeRequest,
    background: BackgroundTasks,
    response: Response,
    client=Depends(get_db),
    collector=Depends(get_domain_collector),
    settings: Settings = Depends(get_app_settings),
):
    """Domain analizini arka planda başlatır veya etkin analizi yeniden kullanır."""

    try:
        target = parse_target(body.domain)

        request = request_analysis(
            client=client,
            target=target.hostname,
            max_active=settings.max_concurrent_analyses,
            reuse_minutes=settings.inflight_reuse_minutes,
        )

    except InvalidDomainError as exc:
        raise api_error(
            422,
            "invalid_domain",
            str(exc),
        ) from exc

    except CapacityExceeded as exc:
        raise api_error(
            429,
            "too_many_active_analyses",
            str(exc),
            headers={"Retry-After": "30"},
        ) from exc

    if not request.reused:
        background.add_task(
            run_analysis,
            client,
            collector,
            request.analysis_id,
        )

    analysis_row = AnalysisRepository(client).get_for_module(request.analysis_id, "domain")

    if analysis_row is None:
        raise api_error(
            404,
            "analysis_not_found",
            "Başlatılan analiz kaydı bulunamadı.",
        )

    links = _analysis_links(request.analysis_id)
    response.headers["Location"] = links["self"]

    return {
        "analysis_id": request.analysis_id,
        "domain": request.domain,
        "status": analysis_row["status"],
        "reused": request.reused,
        "links": links,
    }


@router.get(
    "/analyses",
    response_model=list[DomainAnalysisView],
    summary="Domain analiz geçmişi",
)
def list_domain_analyses(
    domain: str | None = Query(None, max_length=300),
    limit: int = Query(20, ge=1, le=100),
    client=Depends(get_db),
):
    """Son Domain analizlerini listeler."""

    normalized_domain = None

    if domain:
        try:
            normalized_domain = parse_target(domain).hostname
        except InvalidDomainError as exc:
            raise api_error(
                422,
                "invalid_domain",
                str(exc),
            ) from exc

    rows = rs.list_analyses(
        AnalysisRepository(client),
        limit=limit,
        domain=normalized_domain,
    )

    return [
        _analysis_view(row)
        for row in rows
    ]


@router.get(
    "/analyses/{analysis_id}",
    response_model=DomainAnalysisView,
    summary="Domain analiz durumu ve skorları",
)
def get_domain_analysis(
    analysis_id: UUID,
    include: str | None = Query(
        None,
        description="İsteğe bağlı alan: breakdown",
    ),
    client=Depends(get_db),
):
    """Bir Domain analizinin durumunu ve sonuçlarını döndürür."""

    parts = {
        item.strip()
        for item in (include or "").split(",")
        if item.strip()
    }

    invalid = parts - {"breakdown"}

    if invalid:
        raise api_error(
            422,
            "invalid_include",
            f"Desteklenmeyen alanlar: {sorted(invalid)}",
        )

    row = AnalysisRepository(client).get(str(analysis_id))

    if row is None:
        raise api_error(
            404,
            "analysis_not_found",
            "Analiz bulunamadı.",
        )

    return _analysis_view(row, include=parts)


@router.get(
    "/analyses/{analysis_id}/findings",
    response_model=list[DomainFindingView],
    summary="Domain analiz bulguları",
)
def get_domain_findings(
    severity: Severity | None = None,
    category: Category | None = None,
    anomalies_only: bool = False,
    row: dict = Depends(get_finished_analysis),
    client=Depends(get_db),
):
    """Analiz bulgularını filtreleyerek döndürür."""

    findings = rs.get_findings(
        client,
        row["id"],
        severity=severity,
        category=category,
        anomalies_only=anomalies_only,
    )

    return [
        {
            "id": item["id"],
            "code": item["code"],
            "title": item["title"],
            "severity": item["severity"],
            "rationale": item["rationale"],
            "is_anomaly": item["is_anomaly"],
            "entity": item["entity"],
            "details": item["details"],
            "created_at": item["created_at"],
        }
        for item in findings
    ]


@router.get(
    "/analyses/{analysis_id}/evidence",
    response_model=DomainEvidenceResponse,
    summary="Domain kanıtları ve kaynak özeti",
)
def get_domain_evidence(
    row: dict = Depends(get_finished_analysis),
    client=Depends(get_db),
):
    """Analiz kanıtlarını ve kaynak kullanım özetini döndürür."""

    source_rows = EvidenceSourceRepository(client).list_all()

    source_names = {
        item["id"]: item["name"]
        for item in source_rows
        if item.get("id") and item.get("name")
    }

    source_codes = {
        item["id"]: item["code"]
        for item in source_rows
        if item.get("id") and item.get("code")
    }

    evidence_result = rs.get_evidence(
        client,
        row["id"],
        source_names,
    )

    items = []

    for item in evidence_result["items"]:
        if (
            not item.get("observed_at")
            or not item.get("entity")
            or not item.get("description")
        ):
            continue

        source_id = item.get("source_id")

        items.append(
            {
                "id": item["id"],
                "finding_id": item["finding_id"],
                "finding_code": item["finding_code"],
                "source": source_codes.get(source_id),
                "entity": item["entity"],
                "observed_at": item["observed_at"],
                "collected_at": item["collected_at"],
                "description": item["description"],
                "severity": item["severity"],
                "raw": item["raw"],
            }
        )

    evidence_rows = evidence_result["items"]
    grouped: dict[str, dict] = {}

    for item in evidence_rows:
        source_id = item.get("source_id")
        source_code = source_codes.get(source_id)

        if not source_code:
            continue

        group = grouped.setdefault(
            source_code,
            {
                "source_code": source_code,
                "evidence_count": 0,
                "entities": set(),
                "first_observed_at": None,
                "last_observed_at": None,
            },
        )

        group["evidence_count"] += 1

        if item.get("entity"):
            group["entities"].add(item["entity"])

        observed = item.get("observed_at")

        if observed:
            if (
                group["first_observed_at"] is None
                or observed < group["first_observed_at"]
            ):
                group["first_observed_at"] = observed

            if (
                group["last_observed_at"] is None
                or observed > group["last_observed_at"]
            ):
                group["last_observed_at"] = observed

    source_summary = [
        {
            "source_code": group["source_code"],
            "evidence_count": group["evidence_count"],
            "entity_count": len(group["entities"]),
            "first_observed_at": group["first_observed_at"],
            "last_observed_at": group["last_observed_at"],
        }
        for group in grouped.values()
    ]

    return {
        "items": items,
        "source_summary": source_summary,
    }


@router.get(
    "/analyses/{analysis_id}/module-result",
    response_model=DomainModuleResult,
    summary="Ortak sistem sözleşmesi biçiminde Domain sonucu",
)
def get_domain_module_result(
    row: dict = Depends(get_finished_analysis),
    client=Depends(get_db),
):
    """Domain analizini ortak modül sonucu sözleşmesine dönüştürür."""

    if row.get("status") != "completed":
        raise api_error(
            409,
            "analysis_result_unavailable",
            "Modül sonucu için tamamlanmış bir analiz gerekli.",
        )

    finding_rows = rs.get_findings(
        client,
        row["id"],
    )

    source_rows = EvidenceSourceRepository(client).list_all()

    source_names = {
        item["id"]: item["name"]
        for item in source_rows
        if item.get("id") and item.get("name")
    }

    evidence_result = rs.get_evidence(
        client,
        row["id"],
        source_names,
    )

    evidence_by_finding: dict[str, list[EvidenceItem]] = {}

    for item in evidence_result["items"]:
        finding_id = item.get("finding_id")
        source_id = item.get("source_id")
        entity = item.get("entity")
        observed_at = item.get("observed_at")
        description = item.get("description")
        severity = item.get("severity")

        # Ortak EvidenceItem şemasının zorunlu alanları eksikse
        # bu kanıtı ortak modül sonucuna eklemiyoruz.
        if (
            not finding_id
            or not entity
            or not observed_at
            or not description
            or severity not in {"info", "low", "medium", "high", "critical"}
        ):
            continue

        source = source_names.get(source_id) or source_id

        if not source:
            continue

        raw = item.get("raw")

        evidence = EvidenceItem(
            source=str(source),
            entity=entity,
            observed_at=observed_at,
            description=description,
            severity=severity,
            raw=raw if isinstance(raw, dict) else None,
        )

        evidence_by_finding.setdefault(
            str(finding_id),
            [],
        ).append(evidence)

    findings = [
        Finding(
            code=item["code"],
            title=item["title"],
            rationale=item["rationale"],
            severity=item["severity"],
            is_anomaly=item["is_anomaly"],
            evidence=evidence_by_finding.get(str(item["id"]), []),
        )
        for item in finding_rows
    ]

    result = rs.get_module_result(row, finding_rows)

    if not result.get("analyzed_at"):
        raise api_error(
            409,
            "analysis_result_unavailable",
            "Analiz tamamlanma zamanı bulunamadığı için modül sonucu oluşturulamadı.",
        )

    return {
        "module": "domain",
        "entity": result["entity"],
        "risk_score": result["risk_score"],
        "confidence_score": result["confidence_score"],
        "findings": findings,
        "analyzed_at": result["analyzed_at"],
    }
