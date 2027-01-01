"""Risk puanı, confidence değerinden bağımsız hesaplanır."""

from __future__ import annotations

from math import prod

from ..analyzers.findings import ReputationAnalysis
from .context import direct_context
from .config import ScoringConfig
from .correlation import RISK_WEIGHT_FIELDS, correlate_findings
from .models import ReputationScoringContext, RiskScore


def calculate_risk(
    analysis: ReputationAnalysis,
    context: ReputationScoringContext,
    *,
    config: ScoringConfig | None = None,
) -> RiskScore:
    """Veri yetersizliğinde None, değerlendirilebilir risksiz sonuçta 0 döndür."""
    contributions = correlate_findings(analysis, context, config=config)
    context = direct_context(context)
    included = [item.points for item in contributions if item.included]
    score: float | None = None
    if context.collection_status != "failed":
        if included:
            residual = prod(1.0 - points / 100.0 for points in included)
            score = round(100.0 * (1.0 - residual), 2)
        else:
            verdicts = set(context.provider_verdicts.values())
            unknown_rule = any(
                f.category == "indicator" and not f.is_anomaly
                and f.code not in RISK_WEIGHT_FIELDS
                for f in analysis.findings
            )
            disabled = any(
                c.code in RISK_WEIGHT_FIELDS and c.points == 0 for c in contributions
            )
            has_threat = (
                bool(verdicts & {"malicious", "suspicious"})
                or bool(context.blacklist_matches)
                or bool(context.phishing_indicators)
                or bool(context.malware_indicators)
            )
            if not unknown_rule and (
                disabled or ("harmless" in verdicts and not has_threat)
            ):
                score = 0.0
    return RiskScore(score=score, contributions=contributions)
