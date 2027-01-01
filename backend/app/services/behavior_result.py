"""Adapt a Behavior analysis to the current shared ModuleResult draft."""

from __future__ import annotations

from app.schemas.behavior import BehaviorAnalyzeResponse
from modules.behavior.analysis import BehaviorAnalysis
from modules.behavior.privacy import public_data
from app.schemas.integration import EvidenceItem, Finding, ModuleResult


def to_behavior_module_result(
    analysis: BehaviorAnalysis | BehaviorAnalyzeResponse,
    *,
    evidence_source: str = "http_observation",
) -> ModuleResult:
    """Map Behavior findings to the shared app-level integration schema.

    Only a full response carries collection quality and a validated risk score.
    Bare analyses keep the legacy unscored mapping.
    """

    risk_score = None
    confidence_score = None
    if isinstance(analysis, BehaviorAnalyzeResponse):
        confidence_score = analysis.confidence_score
        if analysis.collection_status == "success":
            risk_score = analysis.risk_score
        analysis = analysis.analysis
    if not isinstance(analysis, BehaviorAnalysis):
        raise TypeError("analysis bir BehaviorAnalysis olmalı")
    if not isinstance(evidence_source, str) or not evidence_source.strip():
        raise ValueError("evidence_source boş olmayan bir metin olmalı")

    analysis = BehaviorAnalysis.model_validate(public_data(analysis.model_dump()))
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
                evidence=[] if item.code == "HTTP_NO_RESPONSE" else [evidence],
            )
        )

    return ModuleResult(
        module="behavior",
        entity=analysis.target,
        risk_score=risk_score,
        confidence_score=confidence_score,
        findings=shared_findings,
        analyzed_at=analysis.analyzed_at,
    )


__all__ = [
    "to_behavior_module_result",
]
