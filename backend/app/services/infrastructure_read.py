"""Kayıtlı analiz sonuçlarını API görünümlerine çevirir (framework'ten bağımsız, yalnızca sözlük döndürür)."""
from __future__ import annotations

from typing import Any, Optional

from app.database.repositories import (
    AnalysisRepository, AsnRecordRepository, EvidenceRepository, EvidenceSourceRepository, FeatureRepository,
    FindingRepository, IpAddressRepository,
)
from modules.infrastructure.analyzers.findings import severity_rank
from app.services.infrastructure_evidence_sources import summarize_sources

IN_PROGRESS = ("pending", "running")
INCLUDE_OPTIONS = ("breakdown", "features")


def _links(analysis_id: str) -> dict:
    base = f"/api/infrastructure/analyses/{analysis_id}"
    return {"self": base, "findings": f"{base}/findings", "evidence": f"{base}/evidence",
            "network": f"{base}/network", "module_result": f"{base}/module-result"}


def analysis_summary(row: dict) -> dict:
    bd = row.get("score_breakdown") or {}
    return {
        "id": row["id"], "domain": row["domain"], "status": row["status"],
        "created_at": row.get("created_at"), "started_at": row.get("started_at"), "completed_at": row.get("completed_at"),
        "error_message": row.get("error_message"),
        "risk": {"score": row.get("risk_score"), "level": row.get("risk_level"),
                 "assessment_status": row.get("assessment_status")},
        "confidence": {"score": row.get("confidence_score"), "level": row.get("confidence_level")},
        "score_model_version": row.get("score_model_version"),
        "summary": bd.get("summary"), "data_quality": row.get("data_quality"), "links": _links(row["id"]),
    }


def get_analysis_row(client: Any, analysis_id: str) -> Optional[dict]:
    return AnalysisRepository(client).get_for_module(analysis_id, "infrastructure")


def get_analysis_view(client: Any, analysis_id: str, include: tuple[str, ...] = ()) -> Optional[dict]:
    row = get_analysis_row(client, analysis_id)
    if row is None:
        return None
    view = analysis_summary(row)
    if "breakdown" in include:
        view["score_breakdown"] = row.get("score_breakdown")
    if "features" in include:
        feat = FeatureRepository(client).get(analysis_id)
        view["features"] = (feat or {}).get("features")
    return view


def list_analyses(client: Any, domain: str | None = None, limit: int = 20) -> list[dict]:
    return [analysis_summary(r) for r in AnalysisRepository(client).list_recent(limit=limit, domain=domain, module="infrastructure")]


def _finding_view(r: dict) -> dict:
    d = r.get("details") or {}
    return {"id": r["id"], "code": r["code"], "title": r["title"], "category": r.get("category"), "severity": r["severity"],
            "is_anomaly": bool(r.get("is_anomaly")), "rationale": r["rationale"], "entity": r.get("entity"),
            "affected": d.get("affected", []), "basis": d.get("basis", []),
            "details": {k: v for k, v in d.items() if k not in ("affected", "basis")},
            "rule_version": r.get("rule_version"), "created_at": r.get("created_at")}


def get_findings(client: Any, analysis_id: str, *, severity: str | None = None, category: str | None = None,
                 anomalies_only: bool = False) -> list[dict]:
    rows = FindingRepository(client).list_for_analysis(analysis_id)
    out = [_finding_view(r) for r in rows]
    if severity:
        out = [f for f in out if f["severity"] == severity]
    if category:
        out = [f for f in out if f["category"] == category]
    if anomalies_only:
        out = [f for f in out if f["is_anomaly"]]
    return sorted(out, key=lambda f: (-severity_rank(f["severity"]), f["code"]))


def get_evidence(client: Any, analysis_id: str, *, finding_id: str | None = None, source: str | None = None) -> dict:
    rows = EvidenceRepository(client).list_for_analysis(analysis_id)
    code_by_source = {s["id"]: s["code"] for s in EvidenceSourceRepository(client).list_all()}
    code_by_finding = {f["id"]: f["code"] for f in FindingRepository(client).list_for_analysis(analysis_id)}
    items = [{"id": r["id"], "finding_id": r.get("finding_id"), "finding_code": code_by_finding.get(r.get("finding_id")),
              "source": code_by_source.get(r["source_id"]), "entity": r["entity"], "observed_at": r["observed_at"],
              "collected_at": r.get("collected_at"), "description": r["description"], "severity": r["severity"],
              "raw": r.get("raw")} for r in rows]
    if finding_id:
        items = [i for i in items if i["finding_id"] == finding_id]
    if source:
        items = [i for i in items if i["source"] == source]
    items.sort(key=lambda i: (-severity_rank(i["severity"]), i["finding_code"] or "", i["entity"]))
    summary = summarize_sources([{"source_code": i["source"], "entity": i["entity"], "observed_at": i["observed_at"]}
                                 for i in items if i["source"]])
    return {"items": items, "source_summary": summary}


def get_network(client: Any, analysis_id: str) -> list[dict]:
    asn_by_ip = {r["ip_address_id"]: r for r in AsnRecordRepository(client).list_for_analysis(analysis_id)}
    out = []
    for ip in IpAddressRepository(client).list_for_analysis(analysis_id):
        a = asn_by_ip.get(ip["id"])
        out.append({
            "ip": str(ip["ip_address"]).split("/")[0], "version": ip["ip_version"], "record_type": ip["record_type"],
            "ttl": ip.get("ttl"), "address_category": ip.get("address_category"), "flags": ip.get("flags") or [],
            "collected_at": ip.get("collected_at"),
            "asn": None if a is None else {
                "lookup_status": a["lookup_status"], "asn": a.get("asn"), "origin_asns": a.get("origin_asns") or [],
                "asn_class": a.get("asn_class"), "as_name": a.get("as_name"), "org_name": a.get("org_name"),
                "bgp_prefix": a.get("bgp_prefix"), "registry": a.get("registry"),
                "registry_country_code": a.get("country_code"),     # registry kaydı; fiziksel konum DEĞİL
                "allocated_on": a.get("allocated_on"), "missing_fields": a.get("missing_fields") or [],
                "flags": a.get("flags") or [], "error_message": a.get("error_message"),
                "collected_at": a.get("collected_at")}})
    out.sort(key=lambda x: (x["version"], x["ip"]))
    return out


def get_module_result(client: Any, row: dict) -> dict:
    """Ortak sistem sözleşmesi (schemas/integration.ModuleResult) biçiminde sonuç."""
    ev = get_evidence(client, row["id"])["items"]
    by_finding: dict[str, list] = {}
    for e in ev:
        by_finding.setdefault(e["finding_id"], []).append(
            {"source": e["source"] or "unknown", "entity": e["entity"], "observed_at": e["observed_at"],
             "description": e["description"], "severity": e["severity"], "raw": e["raw"]})
    findings = [{"code": f["code"], "title": f["title"], "rationale": f["rationale"], "severity": f["severity"],
                 "is_anomaly": f["is_anomaly"], "evidence": by_finding.get(f["id"], [])}
                for f in get_findings(client, row["id"])]
    return {"module": "infrastructure", "entity": row["domain"], "risk_score": row.get("risk_score"),
            "confidence_score": row.get("confidence_score"), "findings": findings,
            "analyzed_at": row.get("completed_at") or row.get("created_at")}
