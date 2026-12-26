"""Domain Risk Scoring veri modelleri."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class RiskContribution:
    """Bir bulgunun toplam risk skoruna katkısını temsil eder."""

    code: str
    severity: str
    points: float
    counted: bool
    marginal: float = 0.0
    group: str | None = None
    note: str = ""


@dataclass
class RiskScore:
    """Domain risk değerlendirmesinin standart sonucu."""

    score: float | None
    level: str
    assessment_status: str
    model_version: str
    contributions: list[RiskContribution] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Sonucu JSON uyumlu sözlük biçimine dönüştürür."""
        return asdict(self)
