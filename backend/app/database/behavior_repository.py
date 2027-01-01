"""Ortak Supabase istemcisiyle yalnızca Behavior sonuçlarına erişir."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from app.database.repositories import EvidenceRepository, FindingRepository
from app.schemas.behavior import BehaviorAnalyzeResponse, BehaviorReference
from modules.behavior.analysis import RULES
from app.schemas.behavior_record import BehaviorResultRecord
from app.services.behavior_persistence import build_behavior_record
from modules.behavior.targets import normalize_host


class BehaviorRepositoryError(RuntimeError):
    """Veritabanı işlemi veya dönen kaydın doğrulanması başarısız oldu."""


class BehaviorRecordConflict(BehaviorRepositoryError):
    """Aynı analiz veya collection kimliği farklı bir kayda ait."""


_RISK_FIELDS = {"risk_score", "risk_contributions", "score_model_version"}


def _read_record(row: dict[str, Any]) -> BehaviorResultRecord:
    # 013 projections omit all three columns. A partial projection is corrupt.
    if not isinstance(row, dict):
        raise TypeError("Invalid Behavior row")
    fields = BehaviorResultRecord.model_fields.keys()
    coverage = {"confidence_checks", "confidence_score"}
    if coverage.isdisjoint(row):
        fields = fields - coverage
    if _RISK_FIELDS.isdisjoint(row):
        fields = fields - _RISK_FIELDS
    return BehaviorResultRecord.model_validate({key: row[key] for key in fields})


def _records(response: Any) -> list[BehaviorResultRecord]:
    rows = getattr(response, "data", None)
    if not isinstance(rows, list):
        raise BehaviorRepositoryError("Behavior sorgu yanıtı geçersiz.")
    try:
        # created_at veritabanına aittir. Karşılaştırma yalnızca kayıt sözleşmesini kapsar.
        return [_read_record(row) for row in rows]
    except (KeyError, TypeError, ValueError):
        raise BehaviorRepositoryError("Behavior kaydı doğrulanamadı.") from None


class BehaviorResultRepository:
    TABLE = "behavior_results"

    def __init__(self, client: Any):
        self.client = client

    def save_result(
        self, result: BehaviorAnalyzeResponse, *, source_id: UUID | None = None
    ) -> BehaviorResultRecord:
        return self.save(build_behavior_record(result, source_id=source_id))

    def save(self, record: BehaviorResultRecord) -> BehaviorResultRecord:
        """Tekrar denemesinde yalnızca birebir aynı kaydı kabul eder."""
        record = BehaviorResultRecord.model_validate(record)
        row = record.to_row()
        try:
            response = self.client.table(self.TABLE).insert(row).execute()
        except Exception as exc:
            # Ön okuma eşzamanlı yazmaları engellemez. 013'teki PK ve UNIQUE belirleyicidir.
            if getattr(exc, "code", None) != "23505":
                raise BehaviorRepositoryError("Behavior kaydı eklenemedi.") from None
        else:
            if _records(response) != [record]:
                raise BehaviorRepositoryError("Eklenen Behavior kaydı doğrulanamadı.")
            return record

        existing = self.get_by_collection_id(record.collection_id)
        if existing is None:
            existing = self.get(record.analysis_id)
        if existing is None:
            raise BehaviorRepositoryError("Çakışan Behavior kaydı okunamadı.")
        if existing != record:
            raise BehaviorRecordConflict("Behavior kimliği farklı bir kayıt için kullanılmış.")
        return existing

    def references(self, record: BehaviorResultRecord) -> tuple[BehaviorReference, ...]:
        """Use only joined rows from the saved snapshot. Never expose raw DB text."""
        if record.confidence_checks is None or not record.findings_snapshot:
            return ()
        key = str(record.analysis_id)
        try:
            findings = FindingRepository(self.client).list_for_analysis(key)
            evidence = EvidenceRepository(self.client).list_for_analysis(key)
            ids = {record.analysis_id, record.collection_id, record.assessment_id, record.source_id}
            by_code = {}
            for row in findings:
                identifier = UUID(str(row["id"]))
                if str(row["analysis_id"]) != key or identifier in ids or row["code"] in by_code:
                    return ()
                ids.add(identifier)
                by_code[row["code"]] = identifier
            if set(by_code) != {item.code for item in record.findings_snapshot}:
                return ()
            linked = {}
            for row in evidence:
                identifier = UUID(str(row["id"]))
                parent = UUID(str(row["finding_id"]))
                if (str(row["analysis_id"]) != key or parent not in by_code.values() or parent in linked
                        or identifier in ids or UUID(str(row["source_id"])) != record.source_id):
                    return ()
                linked[parent] = identifier
                ids.add(identifier)
            descriptions = {rule.code: rule.description for rule in RULES}
            return tuple(
                BehaviorReference(code=item.code, finding_id=by_code[item.code],
                                  evidence_id=linked.get(by_code[item.code]) if item.code != "HTTP_NO_RESPONSE" else None,
                                  description=descriptions[item.code])
                for item in record.findings_snapshot
            )
        except Exception:
            # A failed lookup cannot invalidate a committed snapshot or invent IDs.
            return ()

    def get(self, analysis_id: UUID | str) -> BehaviorResultRecord | None:
        return self._get("analysis_id", analysis_id)

    def get_by_collection_id(self, collection_id: UUID | str) -> BehaviorResultRecord | None:
        return self._get("collection_id", collection_id)

    def _get(self, column: str, identifier: UUID | str) -> BehaviorResultRecord | None:
        value = str(UUID(str(identifier)))
        try:
            response = self.client.table(self.TABLE).select("*").eq(column, value).limit(1).execute()
        except Exception:
            raise BehaviorRepositoryError("Behavior kaydı okunamadı.") from None
        records = _records(response)
        return records[0] if records else None

    def list_for_assessment(
        self, assessment_id: UUID | str, *, limit: int = 20, offset: int = 0
    ) -> list[BehaviorResultRecord]:
        return self._list("assessment_id", str(UUID(str(assessment_id))), limit, offset)

    def list_for_host(
        self, host: str, *, limit: int = 20, offset: int = 0
    ) -> list[BehaviorResultRecord]:
        return self._list("host", normalize_host(host), limit, offset)

    def _list(self, column: str, value: str, limit: int, offset: int) -> list[BehaviorResultRecord]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit 1 ile 100 arasında bir tam sayı olmalı.")
        if type(offset) is not int or offset < 0:
            raise ValueError("offset negatif olmayan bir tam sayı olmalı.")
        try:
            # Eşit analiz zamanlarında sayfa sırasını benzersiz kimlik belirler.
            response = (
                self.client.table(self.TABLE)
                .select("*")
                .eq(column, value)
                .order("analyzed_at", desc=True)
                .order("analysis_id", desc=True)
                .range(offset, offset + limit - 1)
                .execute()
            )
        except Exception:
            raise BehaviorRepositoryError("Behavior geçmişi okunamadı.") from None
        return _records(response)
