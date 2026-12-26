from typing import Any

from app.database.repositories import FindingRepository
from modules.infrastructure.analyzers.findings import InfrastructureAnalysis


def save_findings(client: Any, analysis_id: str, analysis: InfrastructureAnalysis) -> list[dict]:
    """Bulguları kaydeder ve (Aşama 9'da evidence bağlamak için) id'li satırları döndürür."""
    rows = [{
        "analysis_id": analysis_id, "code": f.code, "title": f.title, "rationale": f.rationale,
        "severity": f.severity, "is_anomaly": f.is_anomaly, "entity": f.entity, "category": f.category,
        "details": {"affected": f.affected, "basis": f.basis, **f.details}, "rule_version": analysis.rules_version,
    } for f in analysis.findings]
    return FindingRepository(client).add_many(rows)
