"""Modüller arası entegrasyon sözleşmesi (TASLAK).

Skor ölçeği (Aşama 8 kararı): risk_score ve confidence_score 0-100 aralığındadır; risk_score yüksek = daha riskli,
confidence_score yüksek = sonuç daha güvenilir. Diğer modüllerin ölçeği farklıysa entegrasyonda dönüştürülür.

Risk Score ile Confidence Score bilinçli olarak ayrı alanlardır:
- risk_score: İncelenen altyapının risk düzeyi.
- confidence_score: Analiz sonucunun güvenilirlik düzeyi (veri eksikliği/kaynak sayısı vb.).
Veri eksikse risk_score None olabilir; eksik veri güvenli veya riskli sayılmaz.
"""
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical"]


class EvidenceItem(BaseModel):
    source: str = Field(description="Verinin geldiği kaynak (ör. 'dns', 'asn_lookup')")
    entity: str = Field(description="Verinin ilgili olduğu varlık (domain veya IP)")
    observed_at: datetime = Field(description="Verinin gözlemlendiği/toplandığı zaman (UTC)")
    description: str
    severity: Severity = "info"
    raw: Optional[dict] = None


class Finding(BaseModel):
    code: str
    title: str
    rationale: str = Field(description="Bulgunun gerekçesi")
    severity: Severity = "info"
    is_anomaly: bool = False
    evidence: list[EvidenceItem] = []


class ModuleResult(BaseModel):
    """Her analiz modülünün (Domain/Infrastructure/Behavior/Reputation) ortak sistemle paylaştığı çıktı."""
    module: Literal["domain", "infrastructure", "behavior", "reputation"]
    entity: str
    risk_score: Optional[float] = None
    confidence_score: Optional[float] = None
    findings: list[Finding] = []
    analyzed_at: datetime
