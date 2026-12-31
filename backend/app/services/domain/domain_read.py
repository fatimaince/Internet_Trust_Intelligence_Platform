
"""Domain analiz, bulgu ve kanıt kayıtlarını okur."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.database.repositories import (
    EvidenceRepository,
    FindingRepository,
    parse_ts,
)


IN_PROGRESS_STATUSES = {"pending", "running"}

VALID_SEVERITIES = {
    "info",
    "low",
    "medium",
    "high",
    "critical",
}

VALID_CATEGORIES = {
    "data_quality",
    "characteristic",
    "indicator",
    "anomaly",
}


def _utc(value: Any) -> datetime | None:
    """Tarih değerini UTC biçimine dönüştürür."""

    if value is None:
        return None

    parsed = (
        value
        if isinstance(value, datetime)
        else parse_ts(value)
    )

    if parsed is None:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def _iso(value: Any) -> str | None:
    """Geçerli tarih değerini UTC ISO 8601 biçiminde döndürür."""

    parsed = _utc(value)
    return parsed.isoformat() if parsed else None


def summarize_domain_sources(
    evidence: list[dict],
    source_names: dict[str, str],
) -> list[dict]:
    """Kanıt kayıtlarını kaynak bazında özetler."""

    grouped: dict[str, dict] = {}

    for item in evidence:
        source_id = item.get("source_id")

        if not isinstance(source_id, str) or not source_id:
            continue

        group = grouped.setdefault(
            source_id,
            {
                "source_id": source_id,
                "source_name": source_names.get(
                    source_id,
                    source_id,
                ),
                "evidence_count": 0,
                "first_observed_at": None,
                "last_observed_at": None,
            },
        )

        group["evidence_count"] += 1

        observed = _utc(item.get("observed_at"))
        if observed is None:
            continue

        first = _utc(group["first_observed_at"])
        last = _utc(group["last_observed_at"])

        if first is None or observed < first:
            group["first_observed_at"] = observed.isoformat()

        if last is None or observed > last:
            group["last_observed_at"] = observed.isoformat()

    return list(grouped.values())


def analysis_summary(analysis: dict) -> dict:
    """Analiz veritabanı kaydını okunabilir bir sözlüğe dönüştürür."""

    data_quality = analysis.get("data_quality")

    if not isinstance(data_quality, dict):
        data_quality = {}

    return {
        "id": analysis.get("id"),
        "domain": analysis.get("domain"),
        "status": analysis.get("status"),
        "risk_score": analysis.get("risk_score"),
        "risk_level": analysis.get("risk_level"),
        "confidence_score": analysis.get("confidence_score"),
        "confidence_level": analysis.get("confidence_level"),
        "assessment_status": analysis.get("assessment_status"),
        "created_at": _iso(analysis.get("created_at")),
        "started_at": _iso(analysis.get("started_at")),
        "completed_at": _iso(analysis.get("completed_at")),
        "error_message": analysis.get("error_message"),
        "data_quality": data_quality,
    }


def get_analysis_view(
    analysis: dict,
    include: set[str] | None = None,
) -> dict:
    """Analiz detayını istenen ek alanlarla birlikte döndürür."""

    result = analysis_summary(analysis)
    include = include or set()

    unknown = include - {"breakdown"}

    if unknown:
        raise ValueError(
            f"Desteklenmeyen analiz alanları: {sorted(unknown)}"
        )

    if "breakdown" in include:
        data_quality = analysis.get("data_quality")

        if isinstance(data_quality, dict):
            result["score_breakdown"] = data_quality.get(
                "score_breakdown",
                {},
            )

    return result


def list_analyses(
    repository: Any,
    limit: int = 20,
    domain: str | None = None,
) -> list[dict]:
    """Son analizleri listeler."""

    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit tam sayı olmalıdır.")

    if not 1 <= limit <= 100:
        raise ValueError("limit 1 ile 100 arasında olmalıdır.")

    if domain is not None:
        if not isinstance(domain, str) or not domain.strip():
            raise ValueError("domain boş olmayan bir metin olmalıdır.")

        domain = domain.strip()

    rows = repository.list_recent(
        limit=limit,
        domain=domain,
        module="domain",
    )

    return [
        analysis_summary(item)
        for item in rows
        if isinstance(item, dict)
    ]


def get_findings(
    client: Any,
    analysis_id: str,
    severity: str | None = None,
    category: str | None = None,
    anomalies_only: bool = False,
) -> list[dict]:
    """Analiz bulgularını isteğe bağlı filtrelerle döndürür."""

    if severity is not None and severity not in VALID_SEVERITIES:
        raise ValueError("Geçersiz severity filtresi.")

    if category is not None and category not in VALID_CATEGORIES:
        raise ValueError("Geçersiz category filtresi.")

    if not isinstance(anomalies_only, bool):
        raise ValueError("anomalies_only boolean olmalıdır.")

    rows = FindingRepository(client).list_for_analysis(analysis_id)

    result = []

    for row in rows:
        if severity and row.get("severity") != severity:
            continue

        if category and row.get("category") != category:
            continue

        if anomalies_only and row.get("is_anomaly") is not True:
            continue

        details = row.get("details")
        if not isinstance(details, dict):
            details = {}

        result.append(
            {
                "id": row.get("id"),
                "code": row.get("code"),
                "title": row.get("title"),
                "category": row.get("category"),
                "severity": row.get("severity"),
                "is_anomaly": row.get("is_anomaly", False),
                "rationale": row.get("rationale"),
                "entity": row.get("entity"),
                "details": details,
                "rule_version": row.get("rule_version"),
                "created_at": _iso(row.get("created_at")),
            }
        )

    return result


def get_evidence(
    client: Any,
    analysis_id: str,
    source_names: dict[str, str],
) -> dict:
    """Analiz kanıtlarını ve kaynak özetini döndürür."""

    evidence_rows = EvidenceRepository(client).list_for_analysis(
        analysis_id
    )

    finding_rows = FindingRepository(client).list_for_analysis(
        analysis_id
    )

    finding_names = {
        row.get("id"): row.get("code")
        for row in finding_rows
        if row.get("id")
    }

    items = []

    for row in evidence_rows:
        raw = row.get("raw")
        if not isinstance(raw, dict):
            raw = {}

        source_id = row.get("source_id")

        items.append(
            {
                "id": row.get("id"),
                "finding_id": row.get("finding_id"),
                "finding_code": finding_names.get(
                    row.get("finding_id")
                ),
                "source_id": source_id,
                "source_name": source_names.get(
                    source_id,
                    source_id,
                ),
                "entity": row.get("entity"),
                "observed_at": _iso(row.get("observed_at")),
                "collected_at": _iso(row.get("collected_at")),
                "description": row.get("description"),
                "severity": row.get("severity"),
                "raw": raw,
            }
        )

    return {
        "items": items,
        "source_summary": summarize_domain_sources(
            evidence_rows,
            source_names,
        ),
    }


def get_module_result(
    analysis: dict,
    findings: list[dict],
) -> dict:
    """Domain modül sonucunu ortak modül sonucu biçiminde döndürür."""

    if analysis.get("status") in IN_PROGRESS_STATUSES:
        raise ValueError("Analiz henüz tamamlanmadı.")

    return {
        "module": "domain",
        "entity": analysis.get("domain"),
        "risk_score": analysis.get("risk_score"),
        "risk_level": analysis.get("risk_level"),
        "confidence_score": analysis.get("confidence_score"),
        "findings": findings,
        "analyzed_at": _iso(analysis.get("completed_at")),
    }


__all__ = [
    "analysis_summary",
    "get_analysis_view",
    "get_evidence",
    "get_findings",
    "get_module_result",
    "list_analyses",
    "summarize_domain_sources",
]
