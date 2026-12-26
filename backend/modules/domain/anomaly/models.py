"""Domain anomali sonuçlarının veri modeli."""

from copy import deepcopy
from dataclasses import asdict, dataclass, field
import math
from typing import Any

from modules.domain.anomaly.config import (
    MAX_ANOMALY_SCORE,
    MIN_ANOMALY_SCORE,
    VALID_DETECTION_METHODS,
    VALID_SEVERITIES,
)


@dataclass
class Anomaly:
    """Tek bir domain anomalisini temsil eder."""

    code: str
    title: str
    description: str
    feature: str
    value: Any
    anomaly_type: str
    severity: str
    score: float
    evidence: dict[str, Any] = field(default_factory=dict)
    recommendation: str | None = None
    detection_method: str = "rule_based"

    def __post_init__(self) -> None:
        # Zorunlu metin alanlarının boş bırakılmasını engeller.
        required_fields = ("code", "title", "feature", "anomaly_type")

        for name in required_fields:
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string.")

        if not isinstance(self.description, str):
            raise TypeError("description must be a string.")

        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity!r}")

        if isinstance(self.score, bool) or not isinstance(
            self.score, (int, float)
        ):
            raise TypeError("score must be numeric.")

        if not math.isfinite(self.score):
            raise ValueError("score must be finite.")

        if not MIN_ANOMALY_SCORE <= self.score <= MAX_ANOMALY_SCORE:
            raise ValueError("score must be between 0 and 100.")

        if not isinstance(self.evidence, dict):
            raise TypeError("evidence must be a dictionary.")

        if self.recommendation is not None and not isinstance(
            self.recommendation, str
        ):
            raise TypeError("recommendation must be a string or None.")

        if self.detection_method not in VALID_DETECTION_METHODS:
            raise ValueError(
                f"Invalid detection_method: {self.detection_method!r}"
            )

        # Dışarıdan gelen sözlüklerin modelin iç verisini değiştirmesini önler.
        self.evidence = deepcopy(self.evidence)

    def to_dict(self) -> dict[str, Any]:
        """Anomali nesnesini sözlük biçiminde döndürür."""
        return asdict(self)
