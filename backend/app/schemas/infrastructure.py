"""Infrastructure API istek/yanıt şemaları (Pydantic v2)."""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class _Out(BaseModel):
    model_config = ConfigDict(extra="allow")


class AnalyzeRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=300, description="Analiz edilecek alan adı (URL veya IP değil).",
                        examples=["example.com"])


class AnalyzeAccepted(BaseModel):
    analysis_id: str
    domain: str
    status: str = Field(description="pending | running (yeniden kullanıldıysa)")
    reused: bool = Field(False, description="True: aynı domain için aktif bir analiz vardı, yenisi başlatılmadı")
    links: dict[str, str]


class RiskView(_Out):
    score: Optional[float] = Field(None, description="0-100; null = değerlendirilemedi veya henüz hazır değil (0 değildir)")
    level: Optional[str] = None
    assessment_status: Optional[str] = None


class ConfidenceView(_Out):
    score: Optional[float] = Field(None, description="0-100; Risk Score'dan bağımsız güvenilirlik")
    level: Optional[str] = None


class AnalysisView(_Out):
    id: str
    domain: str
    status: str
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    error_message: Optional[str] = None
    risk: RiskView
    confidence: ConfidenceView
    score_model_version: Optional[str] = None
    summary: Optional[str] = None
    data_quality: Optional[dict[str, Any]] = None
    links: dict[str, str]
    score_breakdown: Optional[dict[str, Any]] = None
    features: Optional[dict[str, Any]] = None


class FindingView(_Out):
    id: str
    code: str
    title: str
    category: Optional[str] = None
    severity: str
    is_anomaly: bool = False
    rationale: str
    entity: Optional[str] = None
    affected: list[Any] = []
    basis: list[dict[str, Any]] = []
    details: dict[str, Any] = {}
    rule_version: Optional[str] = None
    created_at: Optional[str] = None


class EvidenceView(_Out):
    id: str
    finding_id: Optional[str] = None
    finding_code: Optional[str] = None
    source: Optional[str] = None
    entity: str
    observed_at: str
    collected_at: Optional[str] = None
    description: str
    severity: str
    raw: Optional[dict[str, Any]] = None


class SourceUsage(_Out):
    source_code: str
    evidence_count: int
    entity_count: int
    first_observed_at: Optional[str] = None
    last_observed_at: Optional[str] = None


class EvidenceResponse(_Out):
    items: list[EvidenceView]
    source_summary: list[SourceUsage]


class NetworkAsn(_Out):
    lookup_status: str
    asn: Optional[int] = None
    origin_asns: list[int] = []
    asn_class: Optional[str] = None
    as_name: Optional[str] = None
    org_name: Optional[str] = None
    bgp_prefix: Optional[str] = None
    registry: Optional[str] = None
    registry_country_code: Optional[str] = Field(None, description="Registry kaydındaki ülke; IP'nin fiziksel konumu DEĞİLDİR")
    allocated_on: Optional[str] = None
    missing_fields: list[str] = []
    flags: list[str] = []
    error_message: Optional[str] = None
    collected_at: Optional[str] = None


class NetworkIp(_Out):
    ip: str
    version: int
    record_type: str
    ttl: Optional[int] = None
    address_category: Optional[str] = None
    flags: list[str] = []
    collected_at: Optional[str] = None
    asn: Optional[NetworkAsn] = None


class ErrorBody(BaseModel):
    code: str
    message: str
    details: Optional[Any] = None


class ErrorResponse(BaseModel):
    error: ErrorBody
