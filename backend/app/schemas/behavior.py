"""Request/response schemas for the Behavior HTTP analysis API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.behavior_record import BehaviorFindingSnapshot, BehaviorObservation
from modules.behavior.analysis import BehaviorAnalysis
from modules.behavior.confidence import ConfidenceScore, Coverage
from modules.behavior.scoring import RiskPoints, RiskScore


class BehaviorAnalyzeRequest(BaseModel):
    """A target plus an optional assessment ID supplied by a shared orchestrator."""

    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=2048)
    assessment_id: UUID | None = Field(
        default=None,
        description=(
            "Ortak orchestrator varsa aynı assessment için diğer modüllerle paylaşılır. "
            "Verilmezse API uygulama katmanında yeni UUID üretir."
        ),
    )

    @field_validator("target")
    @classmethod
    def target_must_not_be_blank(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("target boş olamaz")
        return normalized


class BehaviorReference(BaseModel):
    code: str
    finding_id: UUID
    evidence_id: UUID | None = None
    description: str


class BehaviorAnalyzeResponse(BaseModel):
    """Behavior-native response; no unsupported shared risk score is fabricated."""

    model_config = ConfigDict(extra="forbid")

    module: Literal["behavior"] = "behavior"
    collection_id: UUID
    assessment_id: UUID
    target: str
    collection_status: Literal["success", "partial", "failed"]
    collected_at: str
    collection_error: str | None = None
    normalized_data: dict[str, Any]
    features: dict[str, Any]
    analysis: BehaviorAnalysis
    analysis_id: UUID | None = None
    persistence_status: Literal["not_attempted", "saved", "failed", "conflict"] = "not_attempted"
    references: tuple[BehaviorReference, ...] = ()
    confidence_score: ConfidenceScore | None = None
    confidence_checks: Coverage | None = None
    risk_score: RiskScore | None = None
    score_model_version: str | None = None
    risk_contributions: dict[str, RiskPoints] = Field(default_factory=dict)

    @field_validator("target")
    @classmethod
    def response_target_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("response target boş olamaz")
        return value


class SavedFinding(BehaviorFindingSnapshot):
    title: str


class SavedAnalysis(BaseModel):
    observed_at: datetime
    analyzed_at: datetime
    rules_version: str
    rules_evaluated: tuple[str, ...]
    findings: list[SavedFinding]


class SavedBehaviorResponse(BaseModel):
    """Only persisted report fields. Never expose raw HTTP data or source IDs."""

    module: Literal["behavior"] = "behavior"
    snapshot: Literal[True] = True
    persistence_status: Literal["saved"] = "saved"
    analysis_id: UUID
    assessment_id: UUID
    collection_id: UUID
    target: str
    collection_status: Literal["success", "partial", "failed"]
    collection_error: Literal["collection_partial", "collection_failed"] | None
    references: tuple[BehaviorReference, ...] = ()
    confidence_score: ConfidenceScore | None = None
    confidence_checks: Coverage | None = None
    risk_score: RiskScore | None
    risk_contributions: dict[str, RiskPoints] | None
    score_model_version: str | None
    normalized_data: BehaviorObservation
    has_hsts: bool | None
    has_csp: bool | None
    analysis: SavedAnalysis
