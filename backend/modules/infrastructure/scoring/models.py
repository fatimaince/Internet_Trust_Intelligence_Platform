from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class RiskContribution:
    code: str
    severity: str
    category: str
    points: float                 # kural puanı (severity x kategori çarpanı x kural ağırlığı)
    counted: bool                 # ilişkili bulgularla çift sayımı önlemek için bazıları sayılmaz
    marginal: float               # toplam riske katkısı (puan)
    group: Optional[str] = None
    note: str = ""


@dataclass
class RiskScore:
    score: Optional[float]        # 0-100; None = değerlendirilemedi (0 "güvenli" anlamına gelirdi)
    level: str                    # low | medium | high | critical | not_assessed
    assessment_status: str        # assessed | partial | not_assessable
    contributions: list[RiskContribution] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class ConfidenceComponent:
    name: str
    weight: float                 # yapılandırılmış ağırlık
    effective_weight: float       # uygulanamaz bileşenler çıkarılıp yeniden ölçeklenmiş ağırlık (toplam 100)
    value: Optional[float]        # 0-1; None = uygulanamaz
    points: float
    note: str = ""


@dataclass
class ConfidenceScore:
    score: float                  # 0-100
    level: str                    # low | medium | high
    components: list[ConfidenceComponent] = field(default_factory=list)
    caps_applied: list[str] = field(default_factory=list)
    uncapped_score: float = 0.0


@dataclass
class InfrastructureScores:
    model_version: str
    risk: RiskScore
    confidence: ConfidenceScore
    summary: str

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)
