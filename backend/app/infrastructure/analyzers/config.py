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

    # --- anomali tespiti (Aşama 7) ---
    history_limit: int = 5                    # karşılaştırma için okunacak en fazla önceki analiz
    max_baseline_age_days: int = 90           # bundan eski analiz baseline sayılmaz
    ip_count_change_factor: float = 4.0       # IP sayısı en az bu kat değişirse
    ip_count_change_min_diff: int = 4         # ve mutlak fark en az bu kadarsa
    ttl_drop_from_seconds: int = 1800         # önceki en küçük TTL en az bu kadar iken
    ttl_drop_to_seconds: int = 60             # şimdiki en büyük TTL en çok bu kadar ise
    flux_window_days: int = 7                 # fast-flux benzeri örüntü penceresi
    flux_min_snapshots: int = 3               # pencerede en az bu kadar gözlem (mevcut dahil)
    flux_min_ips: int = 10                    # pencerede en az bu kadar farklı IP
    flux_min_asns: int = 3                    # pencerede en az bu kadar farklı ASN
    flux_max_jaccard: float = 0.2             # ardışık gözlemler arası ortalama IP benzerliği en çok
    flux_max_ttl_seconds: int = 300           # tüm gözlemlerde en büyük TTL en çok

    def __post_init__(self):
        for code, sev in self.severity_overrides.items():
            if sev not in SEVERITIES:
                raise ValueError(f"Geçersiz severity {sev!r} ({code}); geçerli: {SEVERITIES}")
        if self.short_ttl_seconds < 0 or self.recent_allocation_days < 0 or self.multiple_asn_threshold < 2:
            raise ValueError("Eşikler geçersiz.")
        if (self.history_limit < 1 or self.max_baseline_age_days < 1 or self.ip_count_change_factor <= 1
                or self.flux_min_snapshots < 3 or not 0 <= self.flux_max_jaccard <= 1):
            raise ValueError("Anomali eşikleri geçersiz.")
