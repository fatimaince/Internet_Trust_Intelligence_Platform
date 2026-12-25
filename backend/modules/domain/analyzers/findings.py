
"""Domain analiz bulgularının standart veri modeli."""

from dataclasses import asdict, dataclass, field
from typing import Any

from modules.domain.analyzers.config import VALID_SEVERITIES


@dataclass
class Finding:
    """Tek bir domain analiz bulgusunu temsil eder."""

    code: str
    title: str
    description: str
    severity: str
    score: int = 0
    evidence: dict[str, Any] = field(default_factory=dict)
    recommendation: str | None = None

    def __post_init__(self) -> None:
        """Bulgu alanlarının geçerliliğini kontrol eder."""

        if not isinstance(self.code, str) or not self.code.strip():
            raise ValueError("code boş olmayan bir metin olmalıdır.")

        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("title boş olmayan bir metin olmalıdır.")

        if not isinstance(self.description, str):
            raise TypeError("description metin olmalıdır.")

        if (
            not isinstance(self.severity, str)
            or self.severity not in VALID_SEVERITIES
        ):
            raise ValueError(
                f"Geçersiz bulgu şiddeti: {self.severity!r}"
            )

        if (
            isinstance(self.score, bool)
            or not isinstance(self.score, int)
            or self.score < 0
        ):
            raise ValueError(
                "score negatif olmayan bir integer olmalıdır."
            )

        if not isinstance(self.evidence, dict):
            raise TypeError("evidence bir sözlük olmalıdır.")

        if (
            self.recommendation is not None
            and not isinstance(self.recommendation, str)
        ):
            raise TypeError(
                "recommendation metin veya None olmalıdır."
            )

    def to_dict(self) -> dict[str, Any]:
        """Bulgu nesnesini sözlük biçimine dönüştürür."""
        return asdict(self)
