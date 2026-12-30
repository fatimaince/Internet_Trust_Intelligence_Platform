"""Unified assessment v1. Public snapshots contain references, never collector payloads."""

from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import (
    AwareDatetime, BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator,
)

from app.schemas.integration import ModuleResult
from common.envelope import CollectionEnvelope, CollectionStatus, ModuleName

Score = Annotated[float, Field(strict=True, ge=0, le=100, allow_inf_nan=False)]
Version = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")]
AssessmentStatus = Literal["pending", "running", "completed", "partial", "failed"]
RunStatus = Literal[AssessmentStatus, "timed_out", "skipped"]
ErrorCode = Literal[
    "invalid_target", "collection_failed", "collection_partial", "analysis_failed",
    "timeout", "unsupported_target", "unavailable", "storage_failed", "storage_conflict",
]


class _Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class AssessmentCreateRequest(_Contract):
    # Input only. A future endpoint must still apply each module's target checks.
    target: SecretStr = Field(min_length=1, max_length=2048)
    idempotency_key: UUID | None = None

    @field_validator("target")
    @classmethod
    def nonblank(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("A target is required")
        return value


class _Timed(_Contract):
    started_at: AwareDatetime | None = None
    completed_at: AwareDatetime | None = None

    def check_times(self, status: RunStatus) -> None:
        if status == "pending" and self.started_at is not None:
            raise ValueError("Pending work has not started")
        if status not in ("pending", "skipped") and self.started_at is None:
            raise ValueError("Missing start time")
        if (status in ("pending", "running")) != (self.completed_at is None):
            raise ValueError("Only terminal states have a completion time")
        if self.started_at and self.completed_at and self.completed_at < self.started_at:
            raise ValueError("Completion precedes start")


class AssessmentModuleRun(_Timed):
    assessment_id: UUID
    module_run_id: UUID
    module: ModuleName
    analysis_id: UUID | None = None
    collection_ids: tuple[UUID, ...] = ()
    execution_status: RunStatus
    collection_status: CollectionStatus | None = None
    persistence_status: Literal["not_attempted", "saved", "failed", "conflict"] = "not_attempted"
    data_quality: Literal["unknown", "sufficient", "partial", "insufficient"] = "unknown"
    risk_score: Score | None = None
    confidence_score: Score | None = None
    score_model_version: Version | None = None
    finding_ids: tuple[UUID, ...] = ()
    evidence_ids: tuple[UUID, ...] = ()
    error_code: ErrorCode | None = None

    @property
    def execution_ids(self) -> tuple[UUID, ...]:
        analysis = (self.analysis_id,) if self.analysis_id else ()
        return (self.module_run_id, *analysis, *self.collection_ids)

    @model_validator(mode="after")
    def validate_run(self) -> Self:
        status = self.execution_status
        self.check_times(status)
        ids = (self.assessment_id, *self.execution_ids)
        if len(set(ids)) != len(ids):
            raise ValueError("Assessment, run, analysis and collection IDs must be distinct")
        for refs in (self.finding_ids, self.evidence_ids):
            if len(set(refs)) != len(refs):
                raise ValueError("Duplicate reference")
        if status in ("pending", "running", "skipped", "timed_out") and self.confidence_score is not None:
            raise ValueError("No confidence before a result")
        if self.risk_score is not None and (
            status not in ("completed", "partial")
            or self.collection_status == "failed" or self.data_quality == "insufficient"
        ):
            raise ValueError("Unassessable results cannot carry risk, even zero")
        if status == "completed" and self.collection_status == "failed":
            raise ValueError("Failed collection cannot represent a completed result")
        if self.persistence_status == "saved" and self.analysis_id is None:
            raise ValueError("Saved results need a record ID")
        return self

    @classmethod
    def from_result(
        cls, result: ModuleResult, *, assessment_id: UUID, envelopes: tuple[CollectionEnvelope, ...],
        **run_fields,
    ) -> Self:
        """Whitelist public metadata. Each envelope must belong to this run's module and assessment."""
        if any(e.module != result.module or UUID(e.assessment_id) != assessment_id for e in envelopes):
            raise ValueError("Foreign collection")
        statuses = {e.collection_status for e in envelopes}
        if statuses:
            observed = next(iter(statuses)) if len(statuses) == 1 else "partial"
            if run_fields.get("collection_status", observed) != observed:
                raise ValueError("Collection status disagrees with envelopes")
            run_fields["collection_status"] = observed
        return cls(
            assessment_id=assessment_id, module=result.module,
            collection_ids=tuple(UUID(e.collection_id) for e in envelopes),
            risk_score=result.risk_score, confidence_score=result.confidence_score,
            **run_fields,
        )


class TrustSummary(_Contract):
    status: Literal["not_calculated", "not_assessable", "calculated"] = "not_calculated"
    risk_score: Score | None = None
    trust_score: Score | None = None
    confidence_score: Score | None = None
    score_model_version: Version | None = None

    @model_validator(mode="after")
    def check_scores(self) -> Self:
        scored = self.risk_score is not None or self.trust_score is not None
        if self.status == "calculated":
            if not scored or self.score_model_version is None:
                raise ValueError("Calculated assessments require a score and policy version")
        elif scored or self.confidence_score is not None:
            raise ValueError("No scores without a calculation")
        return self


class AssessmentSummary(_Timed):
    assessment_id: UUID
    target_type: Literal["domain", "url"]
    # Only a normalized ASCII hostname is allowed in public views, even for URL input.
    display_target: str = Field(
        max_length=253,
        pattern=r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    )
    status: AssessmentStatus
    trust: TrustSummary = Field(default_factory=TrustSummary)
    error_code: ErrorCode | None = None

    @model_validator(mode="after")
    def validate_summary(self) -> Self:
        self.check_times(self.status)
        if self.status not in ("completed", "partial") and self.trust.status == "calculated":
            raise ValueError("No overall score without usable results")
        return self


class AssessmentDetail(AssessmentSummary):
    modules: tuple[AssessmentModuleRun, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_modules(self) -> Self:
        seen = {self.assessment_id}
        if len({run.module for run in self.modules}) != len(self.modules):
            raise ValueError("Duplicate module")
        for run in self.modules:
            if run.assessment_id != self.assessment_id or seen.intersection(run.execution_ids):
                raise ValueError("Mismatched assessment or reused module identity")
            seen.update(run.execution_ids)
            first_event = run.started_at or run.completed_at
            if self.started_at and first_event and first_event < self.started_at:
                raise ValueError("Run starts before assessment")
            if self.completed_at and run.completed_at and run.completed_at > self.completed_at:
                raise ValueError("Run ends after assessment")
        states = {run.execution_status for run in self.modules}
        if states == {"pending"}:
            allowed = {"pending", "running"}
        elif states & {"pending", "running"}:
            allowed = {"running"}
        elif states == {"completed"}:
            allowed = {"completed"}
        elif states & {"partial", "completed"}:
            allowed = {"partial"}
        else:
            allowed = {"failed"}
        if self.status not in allowed:
            raise ValueError("Assessment status disagrees with module states")
        if self.trust.status == "calculated" and not any(r.risk_score is not None for r in self.modules):
            raise ValueError("No overall score without module risk data")
        return self
