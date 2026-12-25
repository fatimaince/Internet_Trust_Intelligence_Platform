"""Skor motoru: analiz çıktısından Risk Score ve (ondan bağımsız) Confidence Score üretir."""
from __future__ import annotations

from modules.infrastructure.analyzers.findings import InfrastructureAnalysis
from modules.infrastructure.features.schema import InfrastructureFeatures
from modules.infrastructure.models import CleanedCollection

from .confidence import compute_confidence
from .config import SCORE_MODEL_VERSION, ScoreConfig
from .models import InfrastructureScores
from .risk import compute_risk


def score_infrastructure(cleaned: CleanedCollection, features: InfrastructureFeatures,
                         analysis: InfrastructureAnalysis, config: ScoreConfig | None = None) -> InfrastructureScores:
    cfg = config or ScoreConfig()
    risk = compute_risk(features, analysis, cfg)
    conf = compute_confidence(cleaned, features, analysis, risk.assessment_status, cfg)
    risk_txt = "değerlendirilemedi" if risk.score is None else f"{risk.score:g}/100 ({risk.level})"
    summary = (f"Risk: {risk_txt}. Güven: {conf.score:g}/100 ({conf.level}). Risk, altyapının risk düzeyini; "
               "güven, sonucun ne kadar güvenilir olduğunu gösterir ve birbirinden bağımsızdır.")
    return InfrastructureScores(SCORE_MODEL_VERSION, risk, conf, summary)
