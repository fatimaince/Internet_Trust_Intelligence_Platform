"""Veri erişim katmanı. Supabase istemcisini sarar; iş mantığı burada değildir.

İstemci 'duck-typed' kabul edilir (table().select/insert/update/upsert...execute()),
böylece testlerde sahte istemci kullanılabilir.
"""
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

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

    def list_for_analyses(self, analysis_ids: Iterable[str]) -> list[dict]:
        ids = tuple(dict.fromkeys(str(value) for value in analysis_ids))
        if not ids:
            return []
        return self.client.table(self.TABLE).select("*").in_("analysis_id", list(ids)).execute().data or []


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

    def get_many(self, analysis_ids: Iterable[str]) -> dict[str, dict]:
        ids = tuple(dict.fromkeys(str(value) for value in analysis_ids))
        if not ids:
            return {}
        rows = self.client.table(self.TABLE).select("*").in_("analysis_id", list(ids)).execute().data or []
        return {str(row["analysis_id"]): row for row in rows if row.get("analysis_id") is not None}


class FindingRepository(_BulkRepository):
    TABLE = "findings"


class EvidenceRepository(_BulkRepository):
    TABLE = "evidence"

    def list_for_finding(self, finding_id: str) -> list[dict]:
        return self.client.table(self.TABLE).select("*").eq("finding_id", finding_id).execute().data or []

class AssessmentRepository:
    """Persist and read safe snapshots for the shared four-module assessment API."""

    RECORDS = "assessment_records"
    RUNS = "assessment_module_runs"

    def __init__(self, client: Any):
        self.client = client

    def save(self, detail: Any, reservation_id: str | None = None) -> None:
        """Atomically persist the assessment; optionally finalize its DB admission lease."""
        snapshot = detail.model_dump(mode="json")
        trust = snapshot["trust"]
        assessment = {
            "assessment_id": snapshot["assessment_id"],
            "target_type": snapshot["target_type"],
            "display_target": snapshot["display_target"],
            "status": snapshot["status"],
            "trust_status": trust["status"],
            "trust_risk_score": trust["risk_score"],
            "trust_score": trust["trust_score"],
            "trust_confidence_score": trust["confidence_score"],
            "trust_score_model_version": trust["score_model_version"],
            "error_code": snapshot["error_code"],
            "started_at": snapshot["started_at"],
            "completed_at": snapshot["completed_at"],
        }
        modules = snapshot["modules"]
        if reservation_id is None:
            self.client.rpc(
                "persist_assessment_bundle",
                {"p_assessment": assessment, "p_modules": modules},
            ).execute()
        else:
            self.client.rpc(
                "finalize_assessment_bundle",
                {
                    "p_reservation_id": reservation_id,
                    "p_assessment": assessment,
                    "p_modules": modules,
                },
            ).execute()

    @staticmethod
    def _summary(row: dict):
        from app.schemas.assessment import AssessmentSummary, TrustSummary

        trust = TrustSummary(
            status=row.get("trust_status") or "not_calculated",
            risk_score=row.get("trust_risk_score"),
            trust_score=row.get("trust_score"),
            confidence_score=row.get("trust_confidence_score"),
            score_model_version=row.get("trust_score_model_version"),
        )
        return AssessmentSummary(
            assessment_id=row["assessment_id"],
            target_type=row["target_type"],
            display_target=row["display_target"],
            status=row["status"],
            trust=trust,
            error_code=row.get("error_code"),
            started_at=row.get("started_at"),
            completed_at=row.get("completed_at"),
        )

    def get_detail(self, assessment_id: str):
        from app.schemas.assessment import AssessmentDetail

        record = _first(
            self.client.table(self.RECORDS).select("*")
            .eq("assessment_id", assessment_id).limit(1).execute()
        )
        if record is None:
            return None
        rows = (
            self.client.table(self.RUNS).select("*")
            .eq("assessment_id", assessment_id).execute().data or []
        )
        allowed = {
            "module_run_id", "assessment_id", "module", "analysis_id", "collection_ids",
            "execution_status", "collection_status", "persistence_status", "data_quality",
            "risk_score", "confidence_score", "score_model_version", "finding_ids",
            "evidence_ids", "error_code", "started_at", "completed_at",
        }
        runs = [{key: row.get(key) for key in allowed} for row in rows]
        module_order = {"domain": 0, "infrastructure": 1, "behavior": 2, "reputation": 3}
        runs.sort(key=lambda row: module_order.get(row["module"], 99))
        summary = self._summary(record).model_dump()
        return AssessmentDetail(**summary, modules=runs)

    def list_summaries(self, limit: int = 20) -> list:
        if not 1 <= limit <= 100:
            raise ValueError("Assessment history limit must be between 1 and 100")
        rows = (
            self.client.table(self.RECORDS).select("*")
            .order("started_at", desc=True).limit(limit).execute().data or []
        )
        return [self._summary(row) for row in rows]

class ReputationRepository:
    """Persist safe Reputation scores and rule summaries without raw provider payloads."""

    TABLE = "reputation_results"
    # One host can hold many different URLs; look behind them for an exact baseline.
    BASELINE_WINDOW = 200
    # Leaves room for failed or unusable rows; the detector selects at most five.
    BASELINE_ROWS = 50

    def __init__(self, client: Any, *, history_key: str = ""):
        self.client = client
        self.history_key = history_key

    def _row(self, target: str, response: Any) -> dict:
        from modules.reputation.targets import history_code, parse_target

        parsed = parse_target(target)
        if (
            response.module_result.module != "reputation"
            or response.collection_id == response.assessment_id
            or response.analysis_id in {response.assessment_id, response.collection_id}
        ):
            raise ValueError("Invalid Reputation result identity")
        findings = []
        for finding in response.module_result.findings:
            # The integration projection sanitizes text. Persist only the safe public
            # finding fields; provider evidence payloads and indicator URLs are omitted.
            findings.append({
                "code": finding.code,
                "title": finding.title[:300],
                "rationale": finding.rationale[:1000],
                "severity": finding.severity,
                "is_anomaly": finding.is_anomaly,
            })
        code = history_code(parsed, self.history_key)
        return {
            **({"target_key": code} if code else {}),
            "analysis_id": str(response.analysis_id),
            "assessment_id": str(response.assessment_id),
            "collection_id": str(response.collection_id),
            "target_type": parsed.type,
            "target_host": parsed.host,
            "collection_status": response.collection_status,
            "sources": list(response.sources),
            "rules_version": response.rules_version,
            "score_model_version": response.score_model_version,
            "risk_score": response.module_result.risk_score,
            "confidence_score": response.module_result.confidence_score,
            "findings": findings,
            "collected_at": response.collected_at.isoformat(),
            "analyzed_at": response.module_result.analyzed_at.isoformat(),
        }

    def save(self, target: str, response: Any, *, snapshot: Any = None) -> None:
        from modules.reputation.anomaly.history import snapshot_fields

        row = self._row(target, response)
        if snapshot is not None:
            if snapshot.collection_id != response.collection_id:
                raise ValueError("Snapshot belongs to another collection")
            row.update(snapshot_fields(snapshot, self.history_key))
        self.client.table(self.TABLE).insert(row).execute()

    def load_baselines(self, current: Any) -> list | None:
        """Recent records of exactly the same target, or None if it has no identity."""
        from modules.reputation.anomaly.history import snapshot_from_row
        from modules.reputation.targets import history_code, parse_target

        parsed = parse_target(current.entity)
        query = (self.client.table(self.TABLE).select("*")
                 .eq("target_type", parsed.type).eq("target_host", parsed.host))
        if parsed.type == "url":
            code = history_code(parsed, self.history_key)
            if code is None:
                return None
            query = query.eq("target_key", code)
        rows = query.order("analyzed_at", desc=True).limit(self.BASELINE_ROWS).execute().data or []
        restored = (snapshot_from_row(row, current, self.history_key) for row in rows)
        return [item for item in restored if item is not None]

    @staticmethod
    def _detail(row: dict):
        from app.schemas.integration import Finding, ModuleResult
        from app.schemas.reputation import ReputationAnalyzeResponse

        findings = [
            Finding(
                code=item["code"], title=item["title"], rationale=item["rationale"],
                severity=item["severity"], is_anomaly=item["is_anomaly"], evidence=[],
            )
            for item in row.get("findings", [])
        ]
        result = ModuleResult(
            module="reputation",
            entity=row["target_host"],
            risk_score=row.get("risk_score"),
            confidence_score=row["confidence_score"],
            findings=findings,
            analyzed_at=row["analyzed_at"],
        )
        return ReputationAnalyzeResponse(
            analysis_id=row["analysis_id"],
            assessment_id=row["assessment_id"],
            collection_id=row["collection_id"],
            collection_status=row["collection_status"],
            collected_at=row["collected_at"],
            rules_version=row["rules_version"],
            score_model_version=row["score_model_version"],
            sources=tuple(row.get("sources") or ()),
            persistence_status="saved",
            error_code=(
                "collection_partial" if row["collection_status"] == "partial"
                else "collection_failed" if row["collection_status"] == "failed"
                else None
            ),
            module_result=result,
        )

    def get_detail(self, analysis_id: str):
        row = _first(
            self.client.table(self.TABLE).select("*")
            .eq("analysis_id", analysis_id).limit(1).execute()
        )
        return self._detail(row) if row else None

    @staticmethod
    def _identity(row: dict) -> tuple | None:
        """Identify an exact target; a URL without a code is never guessed by host."""
        key = row.get("target_key")
        if row["target_type"] == "url" and not key:
            return None
        return row["target_type"], row["target_host"], key

    @staticmethod
    def _baseline_comparison(current: dict, previous: dict | None, *, requested: bool):
        from app.schemas.reputation import ReputationBaselineComparison

        if not requested:
            return ReputationBaselineComparison(status="not_requested")
        if previous is None:
            return ReputationBaselineComparison(status="no_baseline")

        previous_fields = {
            "previous_analysis_id": previous["analysis_id"],
            "previous_analyzed_at": previous["analyzed_at"],
            "previous_risk_score": previous.get("risk_score"),
            "previous_confidence_score": previous.get("confidence_score"),
        }
        if (
            current["collection_status"] != "success"
            or previous["collection_status"] != "success"
            or current.get("risk_score") is None
            or previous.get("risk_score") is None
        ):
            return ReputationBaselineComparison(
                status="insufficient_data", **previous_fields,
            )
        if (
            current["rules_version"] != previous["rules_version"]
            or current["score_model_version"] != previous["score_model_version"]
        ):
            return ReputationBaselineComparison(
                status="version_mismatch", **previous_fields,
            )

        confidence_delta = None
        if current.get("confidence_score") is not None and previous.get("confidence_score") is not None:
            confidence_delta = round(
                float(current["confidence_score"]) - float(previous["confidence_score"]), 2
            )
        return ReputationBaselineComparison(
            status="comparable",
            **previous_fields,
            risk_score_delta=round(
                float(current["risk_score"]) - float(previous["risk_score"]), 2
            ),
            confidence_score_delta=confidence_delta,
        )

    def list_summaries(self, limit: int = 20, target: str | None = None) -> list:
        if not 1 <= limit <= 100:
            raise ValueError("Reputation history limit must be between 1 and 100")
        query = self.client.table(self.TABLE).select("*")
        target_host = None
        if target is not None:
            from modules.reputation.targets import parse_target
            target_host = parse_target(target).host
            query = query.eq("target_host", target_host)

        # The list shows every record of the host, but each item is compared only
        # with the preceding record of exactly the same target.
        window = self.BASELINE_WINDOW if target_host else limit
        rows = query.order("analyzed_at", desc=True).limit(window).execute().data or []
        from app.schemas.reputation import ReputationHistorySummary
        summaries = []
        for index, row in enumerate(rows[:limit]):
            identity = self._identity(row) if target_host is not None else None
            previous = next(
                (old for old in rows[index + 1:] if self._identity(old) == identity), None,
            ) if identity else None
            comparison = self._baseline_comparison(
                row, previous, requested=target_host is not None,
            )
            summaries.append(ReputationHistorySummary(
                analysis_id=row["analysis_id"],
                assessment_id=row["assessment_id"],
                collection_id=row["collection_id"],
                target_type=row["target_type"],
                display_target=row["target_host"],
                collection_status=row["collection_status"],
                rules_version=row["rules_version"],
                score_model_version=row["score_model_version"],
                risk_score=row.get("risk_score"),
                confidence_score=row["confidence_score"],
                collected_at=row["collected_at"],
                analyzed_at=row["analyzed_at"],
                baseline_comparison=comparison,
            ))
        return summaries

class AssessmentAdmissionRepository:
    """Cross-process admission, idempotency replay and bounded capacity via Postgres RPC."""

    def __init__(self, client: Any):
        self.client = client

    def reserve(
        self,
        target_host: str,
        idempotency_key: str | None,
        fingerprint: str,
        *,
        max_active: int,
        lease_seconds: int = 3600,
    ) -> dict:
        params = {
            "p_target_host": target_host,
            "p_idempotency_key": idempotency_key,
            "p_fingerprint": fingerprint,
            "p_max_active": max_active,
            "p_lease_seconds": lease_seconds,
        }
        data = self.client.rpc("reserve_assessment_admission", params).execute().data
        if isinstance(data, list):
            data = data[0] if data else None
        if not isinstance(data, dict) or data.get("outcome") not in {
            "reserved", "active", "capacity", "conflict", "replay",
        }:
            raise RuntimeError("Invalid assessment admission response")
        if data["outcome"] == "reserved" and not data.get("reservation_id"):
            raise RuntimeError("Missing assessment reservation identity")
        if data["outcome"] == "replay" and not data.get("assessment_id"):
            raise RuntimeError("Missing assessment replay identity")
        return data

    def renew(self, reservation_id: str, *, lease_seconds: int = 900) -> bool:
        data = self.client.rpc(
            "renew_assessment_admission",
            {
                "p_reservation_id": reservation_id,
                "p_lease_seconds": lease_seconds,
            },
        ).execute().data
        if not isinstance(data, bool):
            raise RuntimeError("Invalid assessment lease renewal response")
        return data

    def release(self, reservation_id: str) -> None:
        self.client.rpc(
            "release_assessment_admission",
            {"p_reservation_id": reservation_id},
        ).execute()

