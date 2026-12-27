"""Adapt a Behavior analysis to the current shared ModuleResult draft."""

from __future__ import annotations

from modules.behavior.analysis import BehaviorAnalysis
from app.schemas.integration import EvidenceItem, Finding, ModuleResult

def to_behavior_module_result(
    analysis: BehaviorAnalysis,
    *,
    evidence_source: str,
) -> ModuleResult:
    """Map Behavior findings to the shared app-level integration schema.

    Behavior intentionally does not calculate module-level risk or confidence
    scores. Rule-specific context that is not represented as first-class fields
    in the current ModuleResult draft is retained in EvidenceItem.raw.
    """

    if not isinstance(analysis, BehaviorAnalysis):
        raise TypeError("analysis bir BehaviorAnalysis olmalı")
    if not isinstance(evidence_source, str) or not evidence_source.strip():
        raise ValueError("evidence_source boş olmayan bir metin olmalı")

    shared_findings: list[Finding] = []
    for item in analysis.findings:
        evidence = EvidenceItem(
            source=evidence_source,
            entity=item.entity,
            observed_at=analysis.observed_at,
            description=item.rationale,
            severity=item.severity,
            raw={
                "rules_version": analysis.rules_version,
                "category": item.category,
                "affected": item.affected,
                "basis": item.basis,
                "details": item.details,
            },
        )
        shared_findings.append(
            Finding(
                code=item.code,
                title=item.title,
                rationale=item.rationale,
                severity=item.severity,
                is_anomaly=item.is_anomaly,
                evidence=[evidence],
            )
        )

    return ModuleResult(
        module="behavior",
        entity=analysis.target,
        risk_score=None,
        confidence_score=None,
        findings=shared_findings,
        analyzed_at=analysis.analyzed_at,
    )


__all__ = [
    "to_behavior_module_result",
]
