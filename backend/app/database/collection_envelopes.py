"""Supabase persistence for safe Infrastructure collection envelopes.

The shared envelope schema stays in common.envelope. This repository stores
only the Infrastructure projection produced by envelope_adapter; it never
stores provider payloads, request URLs, or arbitrary error text.
"""
from __future__ import annotations

import re
from typing import Any
from uuid import UUID

from common.envelope import CollectionEnvelope

TABLE = "collection_envelopes"
_ALLOWED_RAW_FIELDS = {
    "ip_address",
    "asn",
    "organization",
    "country",
    "network",
    "hosting_provider",
}
_FIELD_MAX_LENGTHS = {
    "ip_address": 45,
    "asn": 32,
    "organization": 512,
    "country": 8,
    "network": 128,
    "hosting_provider": 256,
}
_ALLOWED_SOURCES = {"dns", "cymru"}


def _first(rows: Any) -> dict | None:
    return rows[0] if isinstance(rows, list) and rows else None


class CollectionEnvelopeRepository:
    """Persist and retrieve Infrastructure envelopes in collection order."""

    def __init__(self, client: Any):
        self.client = client

    @staticmethod
    def _to_row(record: CollectionEnvelope | dict) -> dict:
        envelope = (
            record
            if isinstance(record, CollectionEnvelope)
            else CollectionEnvelope.model_validate(record)
        )
        if envelope.module != "infrastructure":
            raise ValueError("Only Infrastructure collection envelopes are stored here")

        target = envelope.target
        if (
            target != target.strip()
            or target != target.lower()
            or re.search(r"[\s/@?#]", target)
            or len(target) > 253
        ):
            raise ValueError("Infrastructure envelope target must be a normalized host")

        unexpected = set(envelope.raw_data) - _ALLOWED_RAW_FIELDS
        if unexpected:
            raise ValueError(
                f"Unsupported Infrastructure envelope fields: {sorted(unexpected)}"
            )

        raw_data: dict[str, str | int | float | bool | None] = {}
        for key, value in envelope.raw_data.items():
            if value is not None:
                if type(value) not in (str, int, float, bool):
                    raise ValueError(f"Infrastructure field '{key}' must be scalar")
                if isinstance(value, str) and len(value) > _FIELD_MAX_LENGTHS[key]:
                    raise ValueError(f"Infrastructure field '{key}' is too long")
            raw_data[key] = value

        if not set(envelope.sources).issubset(_ALLOWED_SOURCES):
            raise ValueError("Infrastructure envelope contains an unsupported source")

        return {
            "schema_version": envelope.schema_version,
            "collection_id": str(UUID(envelope.collection_id)),
            "assessment_id": str(UUID(envelope.assessment_id)),
            "module": envelope.module,
            "target_host": target,
            "sources": list(envelope.sources),
            "collected_at": envelope.collected_at,
            "collection_status": envelope.collection_status,
            "raw_data": raw_data,
        }

    def add_many(self, records: list[CollectionEnvelope | dict]) -> tuple[str, ...]:
        if not records:
            return ()
        rows = [self._to_row(record) for record in records]
        ids = [row["collection_id"] for row in rows]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate collection_id in Infrastructure envelope batch")

        response = self.client.table(TABLE).insert(rows).execute()
        returned = getattr(response, "data", None)
        if isinstance(returned, list) and len(returned) != len(rows):
            raise RuntimeError("Not all Infrastructure collection envelopes were persisted")
        return tuple(ids)

    def get_many(self, collection_ids: tuple[str, ...] | list[str]) -> tuple[CollectionEnvelope, ...]:
        if not collection_ids:
            return ()
        ids = [str(UUID(str(value))) for value in collection_ids]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate collection_id requested")

        records: list[CollectionEnvelope] = []
        for collection_id in ids:
            response = (
                self.client.table(TABLE)
                .select(
                    "schema_version,collection_id,assessment_id,module,target_host,"
                    "sources,collected_at,collection_status,raw_data"
                )
                .eq("collection_id", collection_id)
                .limit(1)
                .execute()
            )
            row = _first(response.data)
            if row is None:
                raise LookupError(
                    f"Infrastructure collection envelope not found: {collection_id}"
                )
            records.append(
                CollectionEnvelope.model_validate(
                    {
                        "schema_version": row["schema_version"],
                        "collection_id": row["collection_id"],
                        "assessment_id": row["assessment_id"],
                        "module": row["module"],
                        "target": row["target_host"],
                        "sources": row.get("sources") or [],
                        "collected_at": row["collected_at"],
                        "collection_status": row["collection_status"],
                        "raw_data": row.get("raw_data") or {},
                    }
                )
            )
        return tuple(records)
