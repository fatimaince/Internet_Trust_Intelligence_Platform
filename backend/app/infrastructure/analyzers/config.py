"""Analiz kural yapılandırması. Eşikler ve severity değerleri proje kararıdır; kod değiştirmeden ayarlanabilir."""
from __future__ import annotations

from dataclasses import dataclass, field

from .findings import SEVERITIES


@dataclass
class AnalyzerConfig:
    short_ttl_seconds: int = 60              # tüm TTL'ler bu değerin altındaysa SHORT_DNS_TTL
    recent_allocation_days: int = 90         # en genç prefix tahsisi bu günden yeniyse RECENT_PREFIX_ALLOCATION
    multiple_asn_threshold: int = 2          # bu kadar ve üzeri ASN için MULTIPLE_ASNS
    severity_overrides: dict[str, str] = field(default_factory=dict)   # {rule_code: severity}

    def __post_init__(self):
        for code, sev in self.severity_overrides.items():
            if sev not in SEVERITIES:
                raise ValueError(f"Geçersiz severity {sev!r} ({code}); geçerli: {SEVERITIES}")
        if self.short_ttl_seconds < 0 or self.recent_allocation_days < 0 or self.multiple_asn_threshold < 2:
            raise ValueError("Eşikler geçersiz.")
