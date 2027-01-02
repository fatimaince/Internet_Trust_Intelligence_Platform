"""Reputation risk analizi yapılandırması."""

from __future__ import annotations

from types import MappingProxyType
from typing import Final, Mapping

from app.schemas.integration import Severity


# Risk kurallarının sürümü.
RULES_VERSION: Final[str] = "1.3.0"


# Birden fazla zararlı kaynak kararı için minimum kaynak sayısı.
MULTIPLE_MALICIOUS_THRESHOLD: Final[int] = 2


# Risk kurallarının önem seviyeleri.
# Ortak entegrasyon sözleşmesindeki Severity tipi kullanılır.
RULE_SEVERITIES: Final[Mapping[str, Severity]] = MappingProxyType(
    {
        # Provider kararlarına dayalı risk göstergeleri.
        "REP_MALICIOUS_VERDICT": "high",
        "REP_MULTIPLE_MALICIOUS": "critical",
        "REP_SUSPICIOUS_VERDICT": "medium",

        # Kara liste ve tehdit göstergeleri.
        "REP_BLACKLIST_MATCH": "medium",
        "REP_PHISHING_DETECTED": "high",
        "REP_MALWARE_DETECTED": "high",

        # Veri kalitesi ve analiz güvenilirliği.
        "REP_VERDICT_CONFLICT": "info",
        "REP_INSUFFICIENT_DATA": "info",
        "REP_CONTEXT_ONLY": "info",
        "REP_WEAK_SIGNAL": "info",
        "REP_SITE_VERDICT": "info",
        "REP_OUTDATED_SCAN": "info",
        "REP_PARTIAL_COLLECTION": "info",
    }
)