"""Kural motoru: CleanedCollection (+ features) -> InfrastructureAnalysis."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from modules.infrastructure.features.extractor import extract_features
from modules.infrastructure.features.schema import InfrastructureFeatures
from modules.infrastructure.models import CleanedCollection

from modules.infrastructure.anomaly.detector import ANOMALY_RULES, NO_BASELINE_CODE, detect_anomalies
from modules.infrastructure.anomaly.snapshot import Snapshot

from .config import AnalyzerConfig
from .findings import AnalysisFinding, InfrastructureAnalysis, severity_rank
from .rules import RULES, RULES_VERSION, RuleContext


def analyze(cleaned: CleanedCollection, features: InfrastructureFeatures | None = None,
            config: AnalyzerConfig | None = None,
            now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
            history: list[Snapshot] | None = None) -> InfrastructureAnalysis:
    """history=None: anomali adımı istenmedi. history=[] : istendi ama baseline yok (NO_BASELINE üretilir)."""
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
    evaluated = [r.code for r in RULES]
    if history is not None:
        findings.extend(detect_anomalies(cleaned, history, config))
        evaluated += [NO_BASELINE_CODE] + [r.code for r in ANOMALY_RULES]
    findings.sort(key=lambda f: (-severity_rank(f.severity), f.code))
    return InfrastructureAnalysis(domain=cleaned.domain, observed_at=cleaned.collected_at, analyzed_at=now(),
                                  rules_version=RULES_VERSION, rules_evaluated=evaluated, findings=findings)
