"""Puanlama girdileri ve sonuçları. Ortak collection kaydı değişmez."""

from collections.abc import Mapping
from datetime import datetime, timezone
from math import fsum, isclose
from types import MappingProxyType
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints,
    field_serializer, field_validator, model_validator,
)

from common.envelope import CollectionStatus
from ..evidence.models import ReputationEvidenceContext
from ..raw_data import Verdict
from .config import DEFAULT_SCORING_VERSION, Version, confidence_limit

Score = Annotated[float, Field(strict=True, ge=0, le=100, allow_inf_nan=False)]
Entity = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
FeatureValue = bool | int | float | None


class _FrozenModel(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True,
        validate_default=True, allow_inf_nan=False,
    )


class RiskContribution(_FrozenModel):
    """Aday puanı ve puanlama kararını birlikte saklar."""

    code: Entity
    group: Entity
    points: Score
    included: bool
    reason: Entity


class RiskScore(_FrozenModel):
    score: Score | None
    contributions: tuple[RiskContribution, ...] = ()


ConfidenceComponentName = Literal[
    "provider_coverage", "verdict_coverage", "verdict_consistency",
    "evidence_provenance", "provider_diversity",
]
Ratio = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]


class ConfidenceComponent(_FrozenModel):
    name: ConfidenceComponentName
    value: Ratio | None
    weight: Score
    effective_weight: Score
    points: Score
    reason: Entity

    @model_validator(mode="after")
    def validate_points(self) -> "ConfidenceComponent":
        if self.value is None:
            if self.effective_weight != 0 or self.points != 0:
                raise ValueError("Unavailable component must have zero effective weight and points")
        elif not isclose(self.points, self.effective_weight * self.value,
                         rel_tol=1e-12, abs_tol=1e-9):
            raise ValueError("Component points must equal effective_weight * value")
        return self


class ConfidenceScore(_FrozenModel):
    score: Score
    components: tuple[ConfidenceComponent, ...] = ()
    uncapped_score: Score | None = None
    caps_applied: tuple[str, ...] = ()
    overlap_adjustment: Score = 0

    @model_validator(mode="after")
    def validate_breakdown(self) -> "ConfidenceScore":
        names = [component.name for component in self.components]
        if len(set(names)) != len(names):
            raise ValueError("Duplicate confidence component name")
        if self.components:
            if self.uncapped_score is None:
                raise ValueError("Components require uncapped_score")
            total = fsum([c.points for c in self.components] + [self.overlap_adjustment])
            if not isclose(self.uncapped_score, total, rel_tol=1e-12, abs_tol=1e-9):
                raise ValueError("uncapped_score must equal component points plus overlap_adjustment")
        raw = self.uncapped_score if self.uncapped_score is not None else 100.0
        limit = confidence_limit(raw, self.caps_applied)
        if self.score > limit and not isclose(self.score, limit, abs_tol=1e-9, rel_tol=1e-12):
            raise ValueError("Confidence score exceeds rounded raw score or applied cap")
        return self


class _CollectionIdentity(_FrozenModel):
    assessment_id: UUID
    collection_id: UUID
    entity: Entity
    observed_at: AwareDatetime
    collection_status: CollectionStatus

    @field_validator("observed_at")
    @classmethod
    def normalize_time(cls, value: datetime) -> datetime:
        return value.astimezone(timezone.utc)


class ReputationScores(_CollectionIdentity):
    scoring_version: Version = DEFAULT_SCORING_VERSION
    risk: RiskScore
    confidence: ConfidenceScore

    @model_validator(mode="after")
    def validate_failed(self) -> "ReputationScores":
        if self.collection_status == "failed" and (
            self.risk.score is not None or self.confidence.score != 0
        ):
            raise ValueError("Başarısız toplamada risk None, confidence 0 olmalı.")
        return self


class ReputationScoringContext(_CollectionIdentity):
    sources: tuple[str, ...]
    expected_providers: tuple[str, ...] | None = None
    provider_verdicts: Mapping[str, Verdict]
    blacklist_matches: frozenset[str]
    phishing_indicators: frozenset[str]
    malware_indicators: frozenset[str]
    features: Mapping[str, FeatureValue]
    evidence_context: ReputationEvidenceContext | None = None

    @field_validator("provider_verdicts", "features")
    @classmethod
    def freeze_mapping(cls, value: Mapping) -> Mapping:
        return MappingProxyType(dict(value))

    @field_serializer("provider_verdicts", "features")
    def serialize_mapping(self, value: Mapping) -> dict:
        return dict(value)

    @field_serializer(
        "blacklist_matches", "phishing_indicators", "malware_indicators",
        when_used="json",
    )
    def serialize_indicators(self, value: frozenset[str]) -> list[str]:
        return sorted(value)
