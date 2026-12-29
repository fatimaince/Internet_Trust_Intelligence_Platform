from typing import Any

from app.database.repositories import AnalysisRepository
from modules.infrastructure.scoring.models import InfrastructureScores


def save_scores(client: Any, analysis_id: str, scores: InfrastructureScores) -> dict | None:
    """Risk ve Confidence skorlarını AYRI kolonlara, ayrıntılı döküm ile birlikte kaydeder."""
    return AnalysisRepository(client).update(
        analysis_id, risk_score=scores.risk.score, risk_level=scores.risk.level,
        confidence_score=scores.confidence.score, confidence_level=scores.confidence.level,
        assessment_status=scores.risk.assessment_status, score_model_version=scores.model_version,
        score_breakdown={"risk": {"contributions": [vars(c) for c in scores.risk.contributions], "notes": scores.risk.notes},
                         "confidence": {"components": [vars(c) for c in scores.confidence.components],
                                        "caps_applied": scores.confidence.caps_applied,
                                        "uncapped_score": scores.confidence.uncapped_score},
                         "summary": scores.summary})
