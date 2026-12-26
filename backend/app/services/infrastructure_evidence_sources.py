"""Database-backed evidence source registry and usage summaries."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

from app.database.repositories import EvidenceSourceRepository
from modules.infrastructure.evidence.sources import CYMRU, DNS, HISTORY, SOURCE_DEFINITIONS


def ensure_sources(client: Any) -> dict[str, str]:
    """Register/update all evidence sources idempotently and return code -> ID."""
    repo = EvidenceSourceRepository(client)
    return {definition["code"]: repo.register(**definition)["id"] for definition in SOURCE_DEFINITIONS}


def resolve_source_ids(client: Any, codes: Iterable[str] = (DNS, CYMRU, HISTORY)) -> dict[str, str]:
    repo = EvidenceSourceRepository(client)
    result = {}
    for code in codes:
        row = repo.get_by_code(code)
        if not row:
            raise LookupError(
                f"'{code}' kaynağı evidence_sources tablosunda yok; migration 006, 008 ve 012'yi "
                "çalıştırın veya ensure_sources() kullanın."
            )
        result[code] = row["id"]
    return result


def _iso(value) -> str:
    return value.isoformat() if isinstance(value, datetime) else str(value)


def summarize_sources(items: Iterable[dict]) -> list[dict]:
    """Summarize source usage from evidence rows or EvidenceDraft.to_row() dictionaries."""
    accumulated: dict[str, dict] = {}
    for item in items:
        entry = accumulated.setdefault(
            item["source_code"],
            {
                "source_code": item["source_code"],
                "evidence_count": 0,
                "entities": set(),
                "first_observed_at": None,
                "last_observed_at": None,
            },
        )
        entry["evidence_count"] += 1
        entry["entities"].add(item["entity"])
        observed_at = _iso(item["observed_at"])
        entry["first_observed_at"] = (
            observed_at if entry["first_observed_at"] is None
            else min(entry["first_observed_at"], observed_at)
        )
        entry["last_observed_at"] = (
            observed_at if entry["last_observed_at"] is None
            else max(entry["last_observed_at"], observed_at)
        )
    return [
        {**{key: value for key, value in entry.items() if key != "entities"},
         "entity_count": len(entry["entities"])}
        for _, entry in sorted(accumulated.items())
    ]
