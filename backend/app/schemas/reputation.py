"""Public contracts for a single Reputation analysis."""
from datetime import datetime, timezone
import re
from typing import Literal, Self
from uuid import UUID

from pydantic import (
    AwareDatetime, BaseModel, ConfigDict, Field, SecretStr,
    field_validator, model_validator,
)

from common.envelope import CollectionStatus
from .integration import ModuleResult

CollectionError = Literal["collection_partial", "collection_failed"]


def collection_error(status: CollectionStatus) -> CollectionError | None:
    if status == "partial":
        return "collection_partial"
    if status == "failed":
        return "collection_failed"
    return None


class ReputationAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    target: SecretStr = Field(min_length=1, max_length=2048)
    assessment_id: UUID | None = None

    @field_validator("target")
    @classmethod
    def require_target(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("A target is required")
        return value


class ReputationAnalyzeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    analysis_id: UUID
    assessment_id: UUID
    collection_id: UUID
    collection_status: CollectionStatus
    collected_at: AwareDatetime
    rules_version: str = Field(min_length=1, max_length=32, pattern=r"^[0-9]+(\.[0-9]+)*$")
    score_model_version: str = Field(min_length=1, max_length=64)
    sources: tuple[str, ...] = ()
    persistence_status: Literal["not_attempted", "saved", "failed", "conflict"] = "not_attempted"
    error_code: CollectionError | None = None
    module_result: ModuleResult

    @field_validator("collected_at")
    @classmethod
    def utc_time(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ValueError("A timezone is required")
        return value.astimezone(timezone.utc)

    @field_validator("module_result")
    @classmethod
    def utc_result(cls, result: ModuleResult) -> ModuleResult:
        # Work on an independent tree, including nested evidence and raw fields.
        public = result.model_copy(deep=True)
        public.analyzed_at = cls.utc_time(public.analyzed_at)
        for finding in public.findings:
            for item in finding.evidence:
                item.observed_at = cls.utc_time(item.observed_at)
        return public

    @field_validator("score_model_version")
    @classmethod
    def require_version(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Missing scoring version")
        return value

    @model_validator(mode="after")
    def validate_result(self) -> Self:
        result = self.module_result
        if result.module != "reputation":
            raise ValueError("Expected a reputation result")
        if any(re.fullmatch(r"[a-z0-9_]{1,64}", source) is None for source in self.sources):
            raise ValueError("Invalid Reputation source name")
        if len(set(self.sources)) != len(self.sources):
            raise ValueError("Duplicate Reputation source")
        if self.error_code != collection_error(self.collection_status):
            raise ValueError("Error code does not match collection status")
        if self.collection_status == "failed" and (
            result.risk_score is not None or result.confidence_score != 0
        ):
            raise ValueError("Failed collection requires no risk score and zero confidence")
        for score in (result.risk_score, result.confidence_score):
            if score is not None and not 0 <= score <= 100:
                raise ValueError("Invalid score")
        return self



class ReputationBaselineComparison(BaseModel):
    """Version-aware comparison with the immediately preceding result for one target."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal[
        "not_requested", "no_baseline", "comparable",
        "insufficient_data", "version_mismatch",
    ] = "not_requested"
    previous_analysis_id: UUID | None = None
    previous_analyzed_at: AwareDatetime | None = None
    previous_risk_score: float | None = Field(default=None, ge=0, le=100)
    risk_score_delta: float | None = None
    previous_confidence_score: float | None = Field(default=None, ge=0, le=100)
    confidence_score_delta: float | None = None

    @model_validator(mode="after")
    def validate_comparison(self) -> Self:
        if self.status == "comparable":
            if (
                self.previous_analysis_id is None
                or self.previous_analyzed_at is None
                or self.previous_risk_score is None
                or self.risk_score_delta is None
            ):
                raise ValueError("Comparable history requires two valid risk scores")
        elif self.risk_score_delta is not None or self.confidence_score_delta is not None:
            raise ValueError("Non-comparable history cannot contain score deltas")
        return self


class ReputationHistorySummary(BaseModel):
    """Safe list projection for persisted Reputation results."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    analysis_id: UUID
    assessment_id: UUID
    collection_id: UUID
    target_type: Literal["domain", "url", "ip"]
    display_target: str = Field(min_length=1, max_length=253)
    collection_status: CollectionStatus
    rules_version: str
    score_model_version: str
    risk_score: float | None = Field(default=None, ge=0, le=100)
    confidence_score: float = Field(ge=0, le=100)
    collected_at: AwareDatetime
    analyzed_at: AwareDatetime
    baseline_comparison: ReputationBaselineComparison = Field(default_factory=ReputationBaselineComparison)
