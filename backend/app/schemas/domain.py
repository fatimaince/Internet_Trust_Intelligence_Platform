
"""Domain API request and response schemas (Pydantic v2)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.integration import (
    EvidenceItem,
    Finding,
    ModuleResult,
)


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DomainAnalyzeRequest(APIModel):
    domain: str = Field(
        min_length=1,
        max_length=300,
        description="Analiz edilecek domain veya HTTP/HTTPS URL.",
        examples=["example.com"],
    )


class DomainAnalyzeAccepted(APIModel):
    analysis_id: str
    domain: str
    status: Literal["pending", "running"]
    reused: bool = False
    links: dict[str, str]


class DomainRiskView(APIModel):
    score: float | None = Field(default=None, ge=0, le=100)
    level: Literal["low", "medium", "high", "critical"] | None = None
    assessment_status: str | None = None


class DomainConfidenceView(APIModel):
    score: float | None = Field(default=None, ge=0, le=100)
    level: Literal["low", "medium", "high"] | None = None


class DomainAnalysisView(APIModel):
    id: str
    domain: str
    status: Literal["pending", "running", "completed", "failed"]

    created_at: datetime | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_message: str | None = None

    risk: DomainRiskView = Field(default_factory=DomainRiskView)
    confidence: DomainConfidenceView = Field(
        default_factory=DomainConfidenceView
    )

    score_model_version: str | None = None
    summary: str | None = None
    data_quality: dict[str, Any] | None = None
    links: dict[str, str] = Field(default_factory=dict)
    score_breakdown: dict[str, Any] | None = None
    features: dict[str, Any] | None = None


class DomainFindingView(APIModel):
    id: str
    code: str
    title: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    rationale: str
    is_anomaly: bool = False
    entity: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None


class DomainEvidenceView(APIModel):
    id: str
    finding_id: str | None = None
    finding_code: str | None = None
    source: str | None = None
    entity: str
    observed_at: datetime
    collected_at: datetime | None = None
    description: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    raw: dict[str, Any] | None = None


class DomainSourceUsage(APIModel):
    source_code: str
    evidence_count: int = Field(ge=0)
    entity_count: int = Field(ge=0)
    first_observed_at: datetime | None = None
    last_observed_at: datetime | None = None


class DomainEvidenceResponse(APIModel):
    items: list[DomainEvidenceView] = Field(default_factory=list)
    source_summary: list[DomainSourceUsage] = Field(default_factory=list)


class DomainErrorBody(APIModel):
    code: str
    message: str
    details: Any | None = None


class DomainErrorResponse(APIModel):
    error: DomainErrorBody


class DomainModuleResult(ModuleResult):
    """Domain-specific view of the shared module integration contract."""

    module: Literal["domain"] = "domain"
    findings: list[Finding] = Field(default_factory=list)
    analyzed_at: datetime


__all__ = [
    "DomainAnalyzeRequest",
    "DomainAnalyzeAccepted",
    "DomainRiskView",
    "DomainConfidenceView",
    "DomainAnalysisView",
    "DomainFindingView",
    "DomainEvidenceView",
    "DomainSourceUsage",
    "DomainEvidenceResponse",
    "DomainErrorBody",
    "DomainErrorResponse",
    "DomainModuleResult",
    "EvidenceItem",
]
