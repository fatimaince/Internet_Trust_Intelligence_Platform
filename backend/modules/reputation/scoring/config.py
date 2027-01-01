"""Reputation puanlamasının sürümlü varsayılanları."""

from math import fsum, isclose
from types import MappingProxyType
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

DEFAULT_SCORING_VERSION = "1.1.0"
Version = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Weight = Annotated[float, Field(ge=0, le=100, strict=True, allow_inf_nan=False)]


# Sürüm 1.0.0 ile belirlenen ve değişmeyen üst sınırlar.
CONFIDENCE_CAPS = MappingProxyType({
    "failed_collection": 0.0,
    "no_usable_data": 0.0,
    "indicators_only": 40.0,
    "single_known_provider": 60.0,
    "partial_collection": 70.0,
    "unknown_expected_providers": 70.0,
    "partial_provenance": 85.0,
    "unavailable_provenance": 75.0,
})


def confidence_limit(raw: float, caps: tuple[str, ...]) -> float:
    """Ham puanı en düşük geçerli tavana sınırla ve en son yuvarla."""
    limit = raw
    for name in caps:
        if name not in CONFIDENCE_CAPS:
            raise ValueError(f"Unknown confidence cap: {name}")
        limit = min(limit, CONFIDENCE_CAPS[name])
    return round(limit, 2)


class _ConfigModel(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True,
        validate_default=True, allow_inf_nan=False,
    )


class RiskWeights(_ConfigModel):
    multiple_malicious: Weight = 85
    malicious_verdict: Weight = 65
    malware: Weight = 65
    phishing: Weight = 60
    suspicious: Weight = 35
    blacklist: Weight = 30

    @model_validator(mode="after")
    def check_enabled(self) -> "RiskWeights":
        if not any(self.model_dump().values()):
            raise ValueError("En az bir risk ağırlığı pozitif olmalı.")
        return self


class ConfidenceWeights(_ConfigModel):
    provider_coverage: Weight = 30
    verdict_coverage: Weight = 25
    verdict_consistency: Weight = 20
    evidence_provenance: Weight = 15
    provider_diversity: Weight = 10

    @model_validator(mode="after")
    def check_total(self) -> "ConfidenceWeights":
        total = fsum(self.model_dump().values())
        if not isclose(total, 100.0, rel_tol=0.0, abs_tol=1e-9):
            raise ValueError("Confidence ağırlıkları toplamı 100 olmalı.")
        return self


class ScoringConfig(_ConfigModel):
    scoring_version: Version = DEFAULT_SCORING_VERSION
    risk_weights: RiskWeights = Field(default_factory=RiskWeights)
    confidence_weights: ConfidenceWeights = Field(default_factory=ConfidenceWeights)
