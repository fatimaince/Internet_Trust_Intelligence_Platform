from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class EvidenceDraft:
    """Veritabanına yazılmadan önceki kanıt. Her kanıt: hangi kaynaktan, ne zaman, hangi varlık için elde edildi?"""
    finding_code: str
    source_code: str              # evidence_sources.code
    entity: str                   # IP, 'AS<n>' veya domain
    observed_at: datetime         # gözlemin yapıldığı an (kaynağa sorulduğu zaman)
    collected_at: datetime        # kanıt kaydının oluşturulduğu an (analiz zamanı)
    description: str
    severity: str
    raw: dict = field(default_factory=dict)   # yalnızca bulguyu doğrulamaya yetecek minimum ham veri

    def to_row(self) -> dict:
        return {"finding_code": self.finding_code, "source_code": self.source_code, "entity": self.entity,
                "observed_at": self.observed_at.isoformat(), "collected_at": self.collected_at.isoformat(),
                "description": self.description, "severity": self.severity, "raw": self.raw}
