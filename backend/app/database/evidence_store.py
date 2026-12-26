from typing import Any

from app.database.repositories import EvidenceRepository
from modules.infrastructure.evidence.models import EvidenceDraft
from app.services.infrastructure_evidence_sources import resolve_source_ids


def save_evidence(client: Any, analysis_id: str, drafts: list[EvidenceDraft], finding_rows: list[dict]) -> int:
    """Kanıtları, bulgu (finding_id) ve kaynak (source_id) kayıtlarına bağlayarak yazar."""
    finding_ids = {r["code"]: r["id"] for r in finding_rows}
    source_ids = resolve_source_ids(client, sorted({d.source_code for d in drafts})) if drafts else {}
    rows = []
    for d in drafts:
        if d.finding_code not in finding_ids:
            raise LookupError(f"Kanıt için bulgu kaydı yok: {d.finding_code}")
        rows.append({"analysis_id": analysis_id, "finding_id": finding_ids[d.finding_code],
                     "source_id": source_ids[d.source_code], "entity": d.entity,
                     "observed_at": d.observed_at.isoformat(), "collected_at": d.collected_at.isoformat(),
                     "description": d.description, "severity": d.severity, "raw": d.raw})
    return len(EvidenceRepository(client).add_many(rows))
