"""Kural motoru: CleanedCollection (+ features) -> InfrastructureAnalysis."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from app.infrastructure.features.extractor import extract_features
from app.infrastructure.features.schema import InfrastructureFeatures
from app.infrastructure.models import CleanedCollection

from .config import AnalyzerConfig
from .findings import AnalysisFinding, InfrastructureAnalysis, severity_rank
from .rules import RULES, RULES_VERSION, RuleContext


def analyze(cleaned: CleanedCollection, features: InfrastructureFeatures | None = None,
            config: AnalyzerConfig | None = None,
            now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> InfrastructureAnalysis:
    config = config or AnalyzerConfig()
    features = features or extract_features(cleaned)
    ctx = RuleContext(cleaned, features, config)

    findings: list[AnalysisFinding] = []
    for rule in RULES:
        out = rule.evaluate(ctx)
        if out is None:
            continue
        findings.append(AnalysisFinding(
            code=rule.code, title=rule.title, category=rule.category,
            severity=config.severity_overrides.get(rule.code, rule.severity),
            rationale=out.rationale, entity=cleaned.domain, affected=out.affected,
            basis=out.basis, details=out.details))
    findings.sort(key=lambda f: (-severity_rank(f.severity), f.code))
    return InfrastructureAnalysis(domain=cleaned.domain, observed_at=cleaned.collected_at, analyzed_at=now(),
                                  rules_version=RULES_VERSION, rules_evaluated=[r.code for r in RULES], findings=findings)
