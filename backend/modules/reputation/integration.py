"""Convert an existing analysis and scores to the common public contract."""
from __future__ import annotations

import re
from collections.abc import Mapping
from uuid import UUID

from app.schemas.integration import Finding, ModuleResult

from .analyzers.findings import ReputationAnalysis
from .anomaly.snapshot import ReputationSnapshot
from .evidence.generation import build_finding_evidence, safe_value
from .scoring.context import direct_context, resolved_findings
from .scoring.models import ReputationScores, ReputationScoringContext


def _public_text(text: str, fallback: str) -> str:
    """Preserve plain text while masking URLs in place, including future rules."""
    parts = re.split(r"(https?://[^\s]+)", text, flags=re.IGNORECASE)
    for i, part in enumerate(parts):
        if i % 2:
            parts[i] = safe_value(part)
        elif part.strip() and (
            not re.fullmatch(r"[\w .,()/%'–-]{1,300}", part)
            or safe_value(part) != part.strip()
        ):
            return fallback
    return "".join(parts)


def to_reputation_module_result(
    analysis: ReputationAnalysis,
    context: ReputationScoringContext,
    scores: ReputationScores,
    *,
    history: Mapping[UUID, ReputationSnapshot] | None = None,
) -> ModuleResult:
    """Validate the original identities before sanitizing any public fields."""
    for field in ("assessment_id", "collection_id", "entity", "collection_status"):
        if not getattr(analysis, field) == getattr(context, field) == getattr(scores, field):
            raise ValueError(f"Reputation {field} mismatch")
    if scores.observed_at != context.observed_at:
        raise ValueError("Reputation observed_at mismatch")
    if any(f.entity != context.entity for f in analysis.findings):
        raise ValueError("Finding entity mismatch")

    contributions = {c.code: c for c in scores.risk.contributions}
    findings = []
    for finding in resolved_findings(analysis, context, direct_context(context)):
        evidence = build_finding_evidence(finding, context, history=history)
        code = finding.code
        if not re.fullmatch(r"REP_[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}", code):
            raise ValueError("Invalid finding code")
        contribution = contributions.get(code)
        if contribution and evidence:
            group = contribution.group
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", group) or safe_value(group) != group:
                group = "redacted"
            details = {
                "code": code, "group": group, "points": contribution.points,
                "included": contribution.included,
            }
            first = evidence[0]
            evidence[0] = first.model_copy(update={
                "raw": {**(first.raw or {}), "risk_contribution": details},
            })
        findings.append(Finding(
            code=code, severity=finding.severity, is_anomaly=finding.is_anomaly,
            title=_public_text(finding.title, "Reputation finding"),
            rationale=_public_text(finding.rationale, "Sensitive details omitted."),
            evidence=evidence,
        ))

    return ModuleResult(
        module="reputation", entity=safe_value(context.entity),
        risk_score=scores.risk.score, confidence_score=scores.confidence.score,
        findings=findings, analyzed_at=analysis.analyzed_at,
    )
