"""Analiz bulgusu ve sonuç modelleri (yalnızca standart kütüphane)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ("info", "low", "medium", "high", "critical")
CATEGORIES = ("data_quality", "characteristic", "indicator", "anomaly")


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


@dataclass
class AnalysisFinding:
    code: str
    title: str
    category: str                  # data_quality | characteristic | indicator | anomaly (anomaly: Aşama 7)
    severity: str
    rationale: str                 # her bulgu için gerekçe
    entity: str                    # analiz edilen domain
    affected: list[str] = field(default_factory=list)      # ilgili IP/ASN'ler
    basis: list[dict] = field(default_factory=list)        # dayanak feature'lar: [{"feature":..., "value":...}]
    details: dict = field(default_factory=dict)
    is_anomaly: bool = False


@dataclass
class InfrastructureAnalysis:
    domain: str
    observed_at: datetime          # verinin toplandığı zaman
    analyzed_at: datetime          # analizin yapıldığı zaman
    rules_version: str
    rules_evaluated: list[str]
    findings: list[AnalysisFinding] = field(default_factory=list)
