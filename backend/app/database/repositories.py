"""Veri erişim katmanı. Supabase istemcisini sarar; iş mantığı burada değildir.

İstemci 'duck-typed' kabul edilir (table().select/insert/update/upsert...execute()),
böylece testlerde sahte istemci kullanılabilir.
"""
from datetime import datetime, timezone
from typing import Any, Optional

ANALYSIS_STATUSES = ("pending", "running", "completed", "failed")
ANALYSIS_MODULES = ("domain", "infrastructure", "behavior", "reputation")
_ANALYSIS_UPDATABLE = {
    "status", "risk_score", "risk_level", "confidence_score",
    "score_model_version", "error_message", "started_at", "completed_at", "data_quality",
    "confidence_level", "assessment_status", "score_breakdown",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_ts(value) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _first(result) -> Optional[dict]:
    data = result.data or []
    return data[0] if data else None


class EvidenceSourceRepository:
    TABLE = "evidence_sources"

    def __init__(self, client: Any):
        self.client = client

    def list_all(self) -> list[dict]:
        return self.client.table(self.TABLE).select("*").order("code").execute().data or []

    def get_by_code(self, code: str) -> Optional[dict]:
        return _first(self.client.table(self.TABLE).select("*").eq("code", code).limit(1).execute())

    def register(self, code: str, name: str, *, description: str | None = None,
                 base_url: str | None = None, terms_url: str | None = None,
                 requires_api_key: bool = False, rate_limit_note: str | None = None) -> dict:
        """Kaynağı ekler veya (code'a göre) günceller."""
        row = {
            "code": code, "name": name, "description": description, "base_url": base_url,
            "terms_url": terms_url, "requires_api_key": requires_api_key,
            "rate_limit_note": rate_limit_note,
        }
        result = self.client.table(self.TABLE).upsert(row, on_conflict="code").execute()
        return _first(result)  # type: ignore[return-value]


class AnalysisRepository:
    TABLE = "analyses"

    def __init__(self, client: Any):
        self.client = client

    def create(self, domain: str, requested_by: str | None = None, *, module: str | None = None) -> dict:
        if module is not None and module not in ANALYSIS_MODULES:
            raise ValueError(f"Geçersiz analiz modülü: {module}")
        row = {"domain": domain, "status": "pending", "requested_by": requested_by, "module": module}
        return _first(self.client.table(self.TABLE).insert(row).execute())  # type: ignore[return-value]

    def get(self, analysis_id: str) -> Optional[dict]:
        return _first(self.client.table(self.TABLE).select("*").eq("id", analysis_id).limit(1).execute())

    def get_for_module(self, analysis_id: str, module: str) -> Optional[dict]:
        if module not in ANALYSIS_MODULES:
            raise ValueError(f"Geçersiz analiz modülü: {module}")
        return _first(
            self.client.table(self.TABLE).select("*")
            .eq("id", analysis_id).eq("module", module).limit(1).execute()
        )

    def list_recent(
        self, limit: int = 20, domain: str | None = None, *, module: str | None = None
    ) -> list[dict]:
        if module is not None and module not in ANALYSIS_MODULES:
            raise ValueError(f"Geçersiz analiz modülü: {module}")
        q = self.client.table(self.TABLE).select("*")
        if domain:
            q = q.eq("domain", domain)
        if module is not None:
            q = q.eq("module", module)
        return q.order("created_at", desc=True).limit(limit).execute().data or []

    def list_active(
        self, *, domain: str | None = None, module: str | None = None, since: datetime | None = None
    ) -> list[dict]:
        """pending/running analizler (en yeni önce). `since`'den eski kayıtlar çökmüş sayılıp dışlanır."""
        rows: list[dict] = []
        for status in ("pending", "running"):
            q = self.client.table(self.TABLE).select("*").eq("status", status)
            if domain:
                q = q.eq("domain", domain)
            if module is not None:
                if module not in ANALYSIS_MODULES:
                    raise ValueError(f"Geçersiz analiz modülü: {module}")
                q = q.eq("module", module)
            rows += q.execute().data or []
        if since is not None:
            rows = [r for r in rows if (parse_ts(r.get("created_at")) or since) >= since]
        return sorted(rows, key=lambda r: r.get("created_at") or "", reverse=True)

    def update(self, analysis_id: str, **fields: Any) -> Optional[dict]:
        unknown = set(fields) - _ANALYSIS_UPDATABLE
        if unknown:
            raise ValueError(f"Güncellenemeyen alanlar: {sorted(unknown)}")
        if "status" in fields and fields["status"] not in ANALYSIS_STATUSES:
            raise ValueError(f"Geçersiz status: {fields['status']}")
        return _first(self.client.table(self.TABLE).update(fields).eq("id", analysis_id).execute())

    def mark_running(self, analysis_id: str) -> Optional[dict]:
        return self.update(analysis_id, status="running", started_at=_now())

    def mark_failed(self, analysis_id: str, error_message: str) -> Optional[dict]:
        return self.update(analysis_id, status="failed", error_message=error_message[:1000],
                           completed_at=_now())

    def mark_completed(self, analysis_id: str, *, risk_score: float | None, risk_level: str | None,
                       confidence_score: float | None, score_model_version: str | None = None) -> Optional[dict]:
        return self.update(analysis_id, status="completed", risk_score=risk_score, risk_level=risk_level,
                           confidence_score=confidence_score, score_model_version=score_model_version,
                           completed_at=_now())


class _BulkRepository:
    TABLE = ""

    def __init__(self, client: Any):
        self.client = client

    def add_many(self, rows: list[dict]) -> list[dict]:
        """Satırları toplu ekler; eklenen satırları EKLEME SIRASIYLA döndürür."""
        if not rows:
            return []
        return self.client.table(self.TABLE).insert(rows).execute().data or []

    def list_for_analysis(self, analysis_id: str) -> list[dict]:
        return self.client.table(self.TABLE).select("*").eq("analysis_id", analysis_id).execute().data or []


class IpAddressRepository(_BulkRepository):
    TABLE = "ip_addresses"


class AsnRecordRepository(_BulkRepository):
    TABLE = "asn_records"


class CollectionErrorRepository(_BulkRepository):
    TABLE = "collection_errors"


class FeatureRepository:
    TABLE = "infrastructure_features"

    def __init__(self, client: Any):
        self.client = client

    def upsert(self, analysis_id: str, schema_version: str, features: dict) -> dict:
        row = {"analysis_id": analysis_id, "schema_version": schema_version, "features": features}
        return _first(self.client.table(self.TABLE).upsert(row, on_conflict="analysis_id").execute())  # type: ignore[return-value]

    def get(self, analysis_id: str) -> Optional[dict]:
        return _first(self.client.table(self.TABLE).select("*").eq("analysis_id", analysis_id).limit(1).execute())


class FindingRepository(_BulkRepository):
    TABLE = "findings"


class EvidenceRepository(_BulkRepository):
    TABLE = "evidence"

    def list_for_finding(self, finding_id: str) -> list[dict]:
        return self.client.table(self.TABLE).select("*").eq("finding_id", finding_id).execute().data or []
