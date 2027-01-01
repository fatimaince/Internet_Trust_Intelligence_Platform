"""Supabase persistence for the shared collection envelope contract.

The database table is intentionally a transparent projection of CollectionEnvelope.
The schema/migration is owned by the database team; see the PR description for the
exact columns and constraints this repository expects.
"""
from __future__ import annotations

from typing import Any, Iterable
from uuid import UUID

from common.envelope import CollectionEnvelope


class CollectionEnvelopeRepository:
    TABLE = "collection_envelopes"

    def __init__(self, client: Any):
        self.client = client

    def save(self, record: CollectionEnvelope | dict) -> CollectionEnvelope:
        envelope = (
            record if isinstance(record, CollectionEnvelope)
            else CollectionEnvelope.model_validate(record)
        )
        payload = envelope.model_dump(mode="json")
        self.client.table(self.TABLE).insert(payload).execute()
        return envelope

    def get_many(self, collection_ids: Iterable[str | UUID]) -> tuple[CollectionEnvelope, ...]:
        ids = tuple(str(UUID(str(value))) for value in collection_ids)
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate collection IDs are not allowed")
        records: dict[str, CollectionEnvelope] = {}
        for collection_id in ids:
            result = (
                self.client.table(self.TABLE)
                .select("*")
                .eq("collection_id", collection_id)
                .limit(1)
                .execute()
            )
            rows = result.data or []
            if not rows:
                raise LookupError(f"Collection envelope not found: {collection_id}")
            # Supabase may add table metadata (for example id/created_at) that is\n            # not part of the shared envelope contract. Validate only contract fields.\n            payload = {\n                key: value for key, value in rows[0].items()\n                if key in CollectionEnvelope.model_fields\n            }\n            envelope = CollectionEnvelope.model_validate(payload)
            if envelope.collection_id != collection_id:
                raise RuntimeError("Stored collection envelope identity mismatch")
            if envelope.module != "infrastructure":
                raise ValueError("Non-Infrastructure collection envelope returned")
            records[collection_id] = envelope
        return tuple(records[value] for value in ids)
