"""Supabase persistence for Infrastructure collection envelopes."""
from __future__ import annotations

from typing import Any, Iterable
from uuid import UUID

from common.envelope import CollectionEnvelope


class CollectionEnvelopeRepository:
    TABLE = "collection_envelopes"

    def __init__(self, client: Any):
        self.client = client

    @staticmethod
    def _validate(record: CollectionEnvelope | dict) -> CollectionEnvelope:
        envelope = (
            record if isinstance(record, CollectionEnvelope)
            else CollectionEnvelope.model_validate(record)
        )
        if envelope.module != "infrastructure":
            raise ValueError("Only Infrastructure collection envelopes can be persisted here")
        return envelope

    def save(self, record: CollectionEnvelope | dict) -> CollectionEnvelope:
        return self.save_many((record,))[0]

    def save_many(self, records: Iterable[CollectionEnvelope | dict]) -> tuple[CollectionEnvelope, ...]:
        """Validate and insert all envelopes with one database request."""
        envelopes = tuple(self._validate(record) for record in records)
        if not envelopes:
            return ()
        ids = [item.collection_id for item in envelopes]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate collection IDs are not allowed")
        payloads = [item.model_dump(mode="json") for item in envelopes]
        self.client.table(self.TABLE).insert(payloads).execute()
        return envelopes

    def get_many(self, collection_ids: Iterable[str | UUID]) -> tuple[CollectionEnvelope, ...]:
        """Load a requested envelope set with one query, preserving caller order."""
        ids = tuple(str(UUID(str(value))) for value in collection_ids)
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate collection IDs are not allowed")
        if not ids:
            return ()

        result = (
            self.client.table(self.TABLE)
            .select("*")
            .in_("collection_id", list(ids))
            .execute()
        )
        records: dict[str, CollectionEnvelope] = {}
        for row in result.data or []:
            collection_id = str(row.get("collection_id"))
            if collection_id in records:
                raise RuntimeError(f"Duplicate stored collection envelope: {collection_id}")
            payload = {
                key: value for key, value in row.items()
                if key in CollectionEnvelope.model_fields
            }
            envelope = CollectionEnvelope.model_validate(payload)
            if envelope.collection_id != collection_id:
                raise RuntimeError("Stored collection envelope identity mismatch")
            if envelope.module != "infrastructure":
                raise ValueError("Non-Infrastructure collection envelope returned")
            records[collection_id] = envelope

        missing = [value for value in ids if value not in records]
        if missing:
            raise LookupError(f"Collection envelope not found: {missing[0]}")
        return tuple(records[value] for value in ids)
