"""Mevcut analiz ve doğrulanmış bağlamdan iki bağımsız puan üretir."""

from __future__ import annotations

from ..analyzers.findings import ReputationAnalysis
from .confidence import calculate_confidence
from .config import ScoringConfig
from .models import ReputationScores, ReputationScoringContext
from .risk import calculate_risk


def score_reputation(
    analysis: ReputationAnalysis,
    context: ReputationScoringContext,
    *,
    config: ScoringConfig | None = None,
) -> ReputationScores:
    settings = config if config is not None else ScoringConfig()
    # Risk katmanı analiz ve bağlam kimliklerinin eşleşmesini doğrular.
    risk = calculate_risk(analysis, context, config=settings)
    confidence = calculate_confidence(context, config=settings)
    return ReputationScores(
        assessment_id=context.assessment_id,
        collection_id=context.collection_id,
        entity=context.entity,
        observed_at=context.observed_at,
        collection_status=context.collection_status,
        scoring_version=settings.scoring_version,
        risk=risk,
        confidence=confidence,
    )
